package sshclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"rlog/internal/config"
	"rlog/internal/vault"
)

func TestReadLimited(t *testing.T) {
	in := bytes.NewBufferString("0123456789")
	got, truncated, err := readLimited(in, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !truncated {
		t.Fatalf("expected truncated=true")
	}
	if got != "01234" {
		t.Errorf("got %q, want %q", got, "01234")
	}

	in2 := bytes.NewBufferString("0123")
	got2, truncated2, err := readLimited(in2, 5)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if truncated2 {
		t.Fatalf("expected truncated=false")
	}
	if got2 != "0123" {
		t.Errorf("got %q, want %q", got2, "0123")
	}

	// maxBytes == math.MaxInt64 must not overflow to negative.
	got3, truncated3, err := readLimited(strings.NewReader("abc"), math.MaxInt64)
	if err != nil || truncated3 || got3 != "abc" {
		t.Errorf("MaxInt64 readLimited got (%q, %v, %v), want (abc, false, nil)", got3, truncated3, err)
	}
}

func TestReadLimitedAndDrain(t *testing.T) {
	large := strings.Repeat("e", 20000)
	got := readLimitedAndDrain(strings.NewReader(large), 128)
	if len(got) != 128 {
		t.Errorf("got len=%d, want 128", len(got))
	}
}

func TestNativeRunnerErrorHidesPaths(t *testing.T) {
	nr := &NativeRunner{ConnectTimeout: 1 * time.Second}
	_, err := nr.Run(context.Background(), config.HostConfig{
		Hostname:   "127.0.0.1",
		Port:       22,
		User:       "logreader",
		KnownHosts: "/super/secret/known_hosts",
	}, "echo hi", 1024)
	if err == nil {
		t.Fatal("expected error for missing known_hosts")
	}
	pub, ok := PublicMessage(err)
	if !ok {
		t.Fatalf("expected ClientError, got %T: %v", err, err)
	}
	if strings.Contains(pub, "/super/secret/known_hosts") {
		t.Errorf("PublicMessage leaked known_hosts path: %q", pub)
	}
}

func TestBuildAuthMethodsWithVault(t *testing.T) {
	store := vault.NewMemoryStore()
	if err := store.Set("prod", "logreader", "vault-secret-pw"); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	host := config.HostConfig{
		Alias:      "prod",
		User:       "logreader",
		UseKeyring: true,
	}
	methods, _, usedPW, err := buildAuthMethods(host, time.Second, store)
	if err != nil {
		t.Fatalf("buildAuthMethods failed: %v", err)
	}
	if !usedPW {
		t.Fatal("expected usedVaultPassword=true")
	}
	if len(methods) != 2 {
		t.Fatalf("expected 2 auth methods (password + keyboard-interactive), got %d", len(methods))
	}

	// Missing credential must return sanitized ClientError.
	missingHost := config.HostConfig{
		Alias:      "missing",
		User:       "logreader",
		UseKeyring: true,
	}
	if _, _, _, err = buildAuthMethods(missingHost, time.Second, store); err == nil {
		t.Fatal("expected error for missing vault credential")
	} else if pub, ok := PublicMessage(err); !ok || pub != "OS vault credential could not be loaded (run \"rlog add\")" {
		t.Fatalf("unexpected error: %v", err)
	}

	overrideHost := config.HostConfig{
		Alias:       "prod",
		DefaultUser: "logreader",
		User:        "other",
		UseKeyring:  true,
	}
	if _, _, _, err = buildAuthMethods(overrideHost, time.Second, store); err == nil {
		t.Fatal("expected error for missing override user vault credential")
	} else if pub, ok := PublicMessage(err); !ok || !strings.Contains(pub, "separate host entry") {
		t.Fatalf("expected separate host entry hint, got %v", err)
	}
}

func generateTestEd25519(t *testing.T, passphrase string) (ed25519.PrivateKey, ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "test")
	}
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return priv, signer, pem.EncodeToMemory(block)
}

func startTestSSHServer(t *testing.T, srvCfg *ssh.ServerConfig) (host string, port int, knownHostsPath string, conns *atomic.Int64) {
	t.Helper()
	_, hostSigner, _ := generateTestEd25519(t, "")
	srvCfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ = strconv.Atoi(portStr)

	knownHostsPath = filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, hostSigner.PublicKey()) + "\n"
	if err = os.WriteFile(knownHostsPath, []byte(line), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	var count atomic.Int64
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			count.Add(1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				sConn, chans, reqs, hsErr := ssh.NewServerConn(conn, srvCfg)
				if hsErr != nil {
					return
				}
				defer func() { _ = sConn.Close() }()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					if newCh.ChannelType() != "session" {
						_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, chErr := newCh.Accept()
					if chErr != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer func() { _ = channel.Close() }()
						for req := range requests {
							if req.Type == "exec" {
								var payload struct{ Cmd string }
								_ = ssh.Unmarshal(req.Payload, &payload)
								_ = req.Reply(true, nil)
								_, _ = channel.Write([]byte("ok:" + payload.Cmd + "\n"))
								_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
								return
							}
							_ = req.Reply(false, nil)
						}
					}(ch, chReqs)
				}
			}(c)
		}
	}()
	return host, port, knownHostsPath, &count
}

func startTestAgent(t *testing.T, keys ...ed25519.PrivateKey) string {
	t.Helper()
	kr := agent.NewKeyring()
	for _, k := range keys {
		if err := kr.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatalf("agent add: %v", err)
		}
	}
	sock := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("agent listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = agent.ServeAgent(kr, c)
			}()
		}
	}()
	return sock
}

func TestCombinedPublicKeyAuth(t *testing.T) {
	rightPriv, rightSigner, rightPEM := generateTestEd25519(t, "")
	wrongPriv, _, _ := generateTestEd25519(t, "")
	wantBlob := string(ssh.MarshalAuthorizedKey(rightSigner.PublicKey()))

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(ssh.MarshalAuthorizedKey(key)) == wantBlob {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	host, port, knownHosts, _ := startTestSSHServer(t, srvCfg)

	keyFile := filepath.Join(t.TempDir(), "right_ed25519")
	if err := os.WriteFile(keyFile, rightPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	nr := &NativeRunner{ConnectTimeout: 3 * time.Second}

	t.Run("empty agent plus valid key_path", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", startTestAgent(t))
		res, err := nr.Run(context.Background(), config.HostConfig{
			Alias: "t", Hostname: host, Port: port, User: "u",
			KeyPath: keyFile, UseAgent: true, KnownHosts: knownHosts,
		}, "hello", 1024)
		if err != nil || !strings.Contains(res.Stdout, "ok:hello") {
			t.Fatalf("got (%+v, %v)", res, err)
		}
	})

	t.Run("agent with wrong key plus valid key_path", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", startTestAgent(t, wrongPriv))
		res, err := nr.Run(context.Background(), config.HostConfig{
			Alias: "t", Hostname: host, Port: port, User: "u",
			KeyPath: keyFile, UseAgent: true, KnownHosts: knownHosts,
		}, "hello", 1024)
		if err != nil || !strings.Contains(res.Stdout, "ok:hello") {
			t.Fatalf("got (%+v, %v)", res, err)
		}
	})

	t.Run("agent with right key and no key_path", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", startTestAgent(t, rightPriv))
		res, err := nr.Run(context.Background(), config.HostConfig{
			Alias: "t", Hostname: host, Port: port, User: "u",
			UseAgent: true, KnownHosts: knownHosts,
		}, "hello", 1024)
		if err != nil || !strings.Contains(res.Stdout, "ok:hello") {
			t.Fatalf("got (%+v, %v)", res, err)
		}
	})
}

func TestOneShotPasswordAndMCPLatch(t *testing.T) {
	var attempts atomic.Int64
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			attempts.Add(1)
			if string(pass) == "good" {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
		KeyboardInteractiveCallback: func(_ ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := client("", "", []string{"Password: "}, []bool{false})
			if err != nil {
				return nil, err
			}
			attempts.Add(1)
			if len(answers) == 1 && answers[0] == "good" {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	host, port, knownHosts, conns := startTestSSHServer(t, srvCfg)

	store := vault.NewMemoryStore()
	if err := store.Set("srv", "u", "wrong"); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	nr := &NativeRunner{
		ConnectTimeout:        3 * time.Second,
		Vault:                 store,
		RejectFailedPasswords: true,
	}
	hc := config.HostConfig{
		Alias: "srv", Hostname: host, Port: port, User: "u",
		UseKeyring: true, KnownHosts: knownHosts,
	}

	if _, err := nr.Run(context.Background(), hc, "uptime", 1024); err == nil {
		t.Fatal("expected auth failure")
	} else if !IsAuthFailed(err) {
		t.Fatalf("expected AuthFailed=true, got %v", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected exactly 1 password attempt per connection, got %d", got)
	}
	firstConns := conns.Load()

	if _, err := nr.Run(context.Background(), hc, "uptime", 1024); err == nil {
		t.Fatal("expected latched auth failure")
	} else if pub, _ := PublicMessage(err); !strings.Contains(pub, "restart your AI app") {
		t.Fatalf("unexpected latched error: %q", pub)
	}
	if conns.Load() != firstConns {
		t.Fatalf("MCP latch dialed server again: conns %d -> %d", firstConns, conns.Load())
	}
}

func TestVaultKeyAndPassphraseAndPPK(t *testing.T) {
	_, vaultSigner, vaultPEM := generateTestEd25519(t, "")
	_, passSigner, passPEM := generateTestEd25519(t, "s3cr3t-phrase")

	allowed := map[string]bool{
		string(ssh.MarshalAuthorizedKey(vaultSigner.PublicKey())): true,
		string(ssh.MarshalAuthorizedKey(passSigner.PublicKey())):  true,
	}
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if allowed[string(ssh.MarshalAuthorizedKey(key))] {
				return nil, nil
			}
			return nil, os.ErrPermission
		},
	}
	host, port, knownHosts, conns := startTestSSHServer(t, srvCfg)

	store := vault.NewMemoryStore()
	if err := store.SetKind("vk", "u", vault.KindSSHKey, string(vaultPEM)); err != nil {
		t.Fatalf("set vault key: %v", err)
	}
	nr := &NativeRunner{ConnectTimeout: 3 * time.Second, Vault: store}

	sess, err := nr.OpenSession(context.Background(), config.HostConfig{
		Alias: "vk", Hostname: host, Port: port, User: "u",
		UseVaultKey: true, KnownHosts: knownHosts,
	})
	if err != nil {
		t.Fatalf("OpenSession vault key: %v", err)
	}
	defer func() { _ = sess.Close() }()
	before := conns.Load()
	r1, err := sess.Run(context.Background(), "cmd1", 1024)
	if err != nil || !strings.Contains(r1.Stdout, "ok:cmd1") {
		t.Fatalf("cmd1: (%+v, %v)", r1, err)
	}
	r2, err := sess.Run(context.Background(), "cmd2", 1024)
	if err != nil || !strings.Contains(r2.Stdout, "ok:cmd2") {
		t.Fatalf("cmd2: (%+v, %v)", r2, err)
	}
	if conns.Load() != before {
		t.Fatalf("expected 1 TCP connection reused, got %d -> %d", before, conns.Load())
	}

	passKeyFile := filepath.Join(t.TempDir(), "pass_ed25519")
	if err = os.WriteFile(passKeyFile, passPEM, 0o600); err != nil {
		t.Fatalf("write pass key: %v", err)
	}
	if err = store.SetKind("pk", "u", vault.KindPassphrase, "s3cr3t-phrase"); err != nil {
		t.Fatalf("set passphrase: %v", err)
	}
	r3, err := nr.Run(context.Background(), config.HostConfig{
		Alias: "pk", Hostname: host, Port: port, User: "u",
		KeyPath: passKeyFile, KnownHosts: knownHosts,
	}, "cmd3", 1024)
	if err != nil || !strings.Contains(r3.Stdout, "ok:cmd3") {
		t.Fatalf("passphrase key: (%+v, %v)", r3, err)
	}

	ppkFile := filepath.Join(t.TempDir(), "id.ppk")
	if err = os.WriteFile(ppkFile, []byte("PuTTY-User-Key-File-3: ssh-ed25519\n"), 0o600); err != nil {
		t.Fatalf("write ppk: %v", err)
	}
	if _, err = nr.Run(context.Background(), config.HostConfig{
		Alias: "ppk", Hostname: host, Port: port, User: "u",
		KeyPath: ppkFile, KnownHosts: knownHosts,
	}, "cmd4", 1024); err == nil {
		t.Fatal("expected error for .ppk key")
	} else if pub, _ := PublicMessage(err); !strings.Contains(pub, "PuTTYgen") {
		t.Fatalf("expected PuTTYgen hint, got %q", pub)
	}
}
