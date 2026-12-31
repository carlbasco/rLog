package sshclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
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
	if !truncated || got != "01234" {
		t.Errorf("got (%q, %v), want (01234, true)", got, truncated)
	}

	in2 := bytes.NewBufferString("0123")
	got2, truncated2, err := readLimited(in2, 5)
	if err != nil || truncated2 || got2 != "0123" {
		t.Errorf("got (%q, %v, %v), want (0123, false, nil)", got2, truncated2, err)
	}

	got3, truncated3, err := readLimited(strings.NewReader("abc"), math.MaxInt64)
	if err != nil || truncated3 || got3 != "abc" {
		t.Errorf("MaxInt64 readLimited got (%q, %v, %v), want (abc, false, nil)", got3, truncated3, err)
	}
}

func TestReadStderrHeadTail(t *testing.T) {
	mid := strings.Repeat("a", 6000)
	gotMid := readStderrHeadTail(strings.NewReader(mid), 4096, 4096)
	if len(gotMid) != 6000 {
		t.Errorf("expected no duplication for 6000 bytes, got %d", len(gotMid))
	}

	big := strings.Repeat("H", 4096) + strings.Repeat("M", 10000) + "\nrlog-exit:1\n"
	gotBig := readStderrHeadTail(strings.NewReader(big), 4096, 4096)
	if !strings.HasPrefix(gotBig, "HHHH") || !strings.HasSuffix(gotBig, "\nrlog-exit:1\n") {
		t.Errorf("head/tail missing expected markers, len=%d", len(gotBig))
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
	if !ok || strings.Contains(pub, "/super/secret/known_hosts") {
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
	res, err := buildAuthMethods(context.Background(), host, time.Second, store)
	if err != nil {
		t.Fatalf("buildAuthMethods failed: %v", err)
	}
	if !res.usedVaultPassword || len(res.methods) != 2 {
		t.Fatalf("unexpected auth build result: usedPW=%v methods=%d", res.usedVaultPassword, len(res.methods))
	}

	missingHost := config.HostConfig{Alias: "missing", User: "logreader", UseKeyring: true}
	if _, err = buildAuthMethods(context.Background(), missingHost, time.Second, store); err == nil {
		t.Fatal("expected error for missing vault credential")
	} else if pub, ok := PublicMessage(err); !ok || pub != "OS vault credential could not be loaded (run \"rlog add\")" {
		t.Fatalf("unexpected error: %v", err)
	}

	overrideHost := config.HostConfig{Alias: "prod", DefaultUser: "logreader", User: "other", UseKeyring: true}
	if _, err = buildAuthMethods(context.Background(), overrideHost, time.Second, store); err == nil {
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

func startTestSSHServer(t *testing.T, srvCfg *ssh.ServerConfig, hostSigners ...ssh.Signer) (host string, port int, knownHostsPath string, conns *atomic.Int64) {
	t.Helper()
	if len(hostSigners) == 0 {
		_, defaultSigner, _ := generateTestEd25519(t, "")
		hostSigners = []ssh.Signer{defaultSigner}
	}
	for _, s := range hostSigners {
		srvCfg.AddHostKey(s)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	addr := ln.Addr().String()
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ = strconv.Atoi(portStr)

	knownHostsPath = filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, hostSigners[0].PublicKey()) + "\n"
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

func startCustomSSHServer(t *testing.T, srvCfg *ssh.ServerConfig, onChan func(ssh.NewChannel)) (host string, port int, knownHostsPath string) {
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

	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				sConn, chans, reqs, hsErr := ssh.NewServerConn(conn, srvCfg)
				if hsErr != nil {
					return
				}
				defer func() { _ = sConn.Close() }()
				go ssh.DiscardRequests(reqs)
				for newCh := range chans {
					onChan(newCh)
				}
			}(c)
		}
	}()
	return host, port, knownHostsPath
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
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket ssh-agent test")
	}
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
			time.Sleep(50 * time.Millisecond)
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
	host, port, knownHosts, _ := startTestSSHServer(t, srvCfg)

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

	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = nr.Run(context.Background(), hc, "uptime", 1024)
		}(i)
	}
	wg.Wait()

	if got := attempts.Load(); got != 1 {
		t.Fatalf("expected exactly 1 password attempt across 5 concurrent calls, got %d", got)
	}
	for i, err := range errs {
		if err == nil || !IsAuthFailed(err) {
			t.Errorf("call %d expected AuthFailed, got %v", i, err)
		}
		if pub, _ := PublicMessage(err); !strings.Contains(pub, `host "srv"`) || strings.Contains(pub, "restart") {
			t.Errorf("unexpected error msg for call %d: %q", i, pub)
		}
	}

	// Updating the password in the vault must work immediately without restarting.
	if err := store.Set("srv", "u", "good"); err != nil {
		t.Fatalf("store.Set good: %v", err)
	}
	res, err := nr.Run(context.Background(), hc, "uptime", 1024)
	if err != nil || !strings.Contains(res.Stdout, "ok:uptime") {
		t.Fatalf("expected updated password to succeed without restart, got (%+v, %v)", res, err)
	}
}

func TestMCPLatchNoPasswordAuthDoesNotBlock(t *testing.T) {
	_, _, keyPEM := generateTestEd25519(t, "")
	_ = keyPEM
	srvCfg := &ssh.ServerConfig{
		NoClientAuth: false,
		PublicKeyCallback: func(_ ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) {
			return nil, os.ErrPermission
		},
	}
	host, port, knownHosts, _ := startTestSSHServer(t, srvCfg)
	store := vault.NewMemoryStore()
	_ = store.Set("nopw", "u", "secret")
	nr := &NativeRunner{ConnectTimeout: 2 * time.Second, Vault: store, RejectFailedPasswords: true}
	hc := config.HostConfig{Alias: "nopw", Hostname: host, Port: port, User: "u", UseKeyring: true, KnownHosts: knownHosts}

	_, _ = nr.Run(context.Background(), hc, "uptime", 1024)
	if msg, blocked := nr.checkPasswordBlocked(passwordLatchKey("u", "secret")); blocked {
		t.Fatalf("password that was never sent must not be blocked: %q", msg)
	}
}

func TestMCPLatchIncompleteAllowsOneRetryThenBlocks(t *testing.T) {
	key := passwordLatchKey("u", "pw")
	nr := &NativeRunner{RejectFailedPasswords: true}

	nr.recordPasswordOutcome(key, "h1", false, false)
	if _, blocked := nr.checkPasswordBlocked(key); blocked {
		t.Fatalf("expected 1 incomplete login to allow retry")
	}
	nr.recordPasswordOutcome(key, "h1", false, false)
	msg, blocked := nr.checkPasswordBlocked(key)
	if !blocked || !strings.Contains(msg, "login did not finish") {
		t.Fatalf("expected 2 incomplete logins to block with 'login did not finish', got (%q, %v)", msg, blocked)
	}
}

func TestSessionOpenAndExecTimeout(t *testing.T) {
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}

	t.Run("stalled session open", func(t *testing.T) {
		host, port, kh := startCustomSSHServer(t, srvCfg, func(_ ssh.NewChannel) {
			time.Sleep(5 * time.Second)
		})
		nr := &NativeRunner{ConnectTimeout: 2 * time.Second}
		sess, err := nr.OpenSession(context.Background(), config.HostConfig{
			Alias: "s", Hostname: host, Port: port, User: "u", UseAgent: false,
			KnownHosts: kh, KeyPath: writeTempKey(t),
		})
		if err != nil {
			t.Fatalf("OpenSession: %v", err)
		}
		defer func() { _ = sess.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = sess.Run(ctx, "uptime", 1024)
		if err == nil {
			t.Fatal("expected timeout error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("stalled session open took %v, expected bounded timeout", elapsed)
		}
	})

	t.Run("stalled exec reply", func(t *testing.T) {
		host, port, kh := startCustomSSHServer(t, srvCfg, func(newCh ssh.NewChannel) {
			_, reqs, err := newCh.Accept()
			if err != nil {
				return
			}
			for range reqs {
				time.Sleep(5 * time.Second)
			}
		})
		nr := &NativeRunner{ConnectTimeout: 2 * time.Second}
		sess, err := nr.OpenSession(context.Background(), config.HostConfig{
			Alias: "s", Hostname: host, Port: port, User: "u",
			KnownHosts: kh, KeyPath: writeTempKey(t),
		})
		if err != nil {
			t.Fatalf("OpenSession: %v", err)
		}
		defer func() { _ = sess.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err = sess.Run(ctx, "uptime", 1024)
		if err == nil {
			t.Fatal("expected timeout error")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("stalled exec took %v, expected bounded timeout", elapsed)
		}
	})
}

func writeTempKey(t *testing.T) string {
	t.Helper()
	_, _, pemBytes := generateTestEd25519(t, "")
	p := filepath.Join(t.TempDir(), "id_ed25519")
	if err := os.WriteFile(p, pemBytes, 0o600); err != nil {
		t.Fatalf("write temp key: %v", err)
	}
	return p
}

func TestHostKeyAlgorithmNegotiation(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa gen: %v", err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatalf("ecdsa signer: %v", err)
	}
	_, edSigner, _ := generateTestEd25519(t, "")

	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	host, port, _, _ := startTestSSHServer(t, srvCfg, ecSigner, edSigner)
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	// Save ONLY the ED25519 key in known_hosts while server offers ECDSA first.
	kh := filepath.Join(t.TempDir(), "known_hosts")
	line := knownhosts.Line([]string{knownhosts.Normalize(addr)}, edSigner.PublicKey()) + "\n"
	if err = os.WriteFile(kh, []byte(line), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	nr := &NativeRunner{ConnectTimeout: 3 * time.Second}
	res, err := nr.Run(context.Background(), config.HostConfig{
		Alias: "multi", Hostname: host, Port: port, User: "u",
		KeyPath: writeTempKey(t), KnownHosts: kh,
	}, "ping", 1024)
	if err != nil || !strings.Contains(res.Stdout, "ok:ping") {
		t.Fatalf("expected ED25519 selection when only ED25519 saved, got (%+v, %v)", res, err)
	}

	// Legacy RSA key in known_hosts should negotiate with RSA server.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa gen: %v", err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatalf("rsa signer: %v", err)
	}
	rHost, rPort, rKH, _ := startTestSSHServer(t, &ssh.ServerConfig{NoClientAuth: true}, rsaSigner)
	res, err = nr.Run(context.Background(), config.HostConfig{
		Alias: "rsa", Hostname: rHost, Port: rPort, User: "u",
		KeyPath: writeTempKey(t), KnownHosts: rKH,
	}, "ping", 1024)
	if err != nil || !strings.Contains(res.Stdout, "ok:ping") {
		t.Fatalf("expected legacy ssh-rsa known_hosts entry to succeed, got (%+v, %v)", res, err)
	}

	// @cert-authority line should enable cert algos without adding CA key type as plain.
	caKH := filepath.Join(t.TempDir(), "ca_kh")
	caLine := "@cert-authority " + knownhosts.Normalize(addr) + " " + string(ssh.MarshalAuthorizedKey(edSigner.PublicKey()))
	if err = os.WriteFile(caKH, []byte(caLine), 0o600); err != nil {
		t.Fatalf("write ca known_hosts: %v", err)
	}
	probe, err := ProbeKnownHosts(caKH, addr, &net.TCPAddr{IP: net.ParseIP(host), Port: port})
	if err != nil {
		t.Fatalf("ProbeKnownHosts ca: %v", err)
	}
	if !probe.HasCertCA || len(probe.PlainTypes) != 0 {
		t.Errorf("expected HasCertCA=true and no PlainTypes, got %+v", probe)
	}
	algos := HostKeyAlgorithmsFromProbe(probe)
	if len(algos) == 0 || !strings.Contains(algos[0], "cert-v01") {
		t.Errorf("expected cert algos from @cert-authority, got %v", algos)
	}
}

func TestNativeSessionRunOverMaxBytesKeepsTailAndExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	host, port, kh := startCustomSSHServer(t, srvCfg, func(newCh ssh.NewChannel) {
		ch, reqs, err := newCh.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = ch.Close() }()
			for req := range reqs {
				if req.Type == "exec" {
					var payload struct{ Cmd string }
					_ = ssh.Unmarshal(req.Payload, &payload)
					_ = req.Reply(true, nil)
					c := exec.Command("/bin/sh", "-c", payload.Cmd)
					c.Stdout = ch
					c.Stderr = ch.Stderr()
					code := 0
					if runErr := c.Run(); runErr != nil {
						var ee *exec.ExitError
						if errors.As(runErr, &ee) {
							code = ee.ExitCode()
						}
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
					return
				}
				_ = req.Reply(false, nil)
			}
		}()
	})

	nr := &NativeRunner{ConnectTimeout: 3 * time.Second}
	cmd := `{ i=1; while [ "$i" -le 200 ]; do printf "line-%03d %s\n" "$i" "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"; i=$((i+1)); done; printf '\nrlog-exit:%d\n' $? >&2; } | tail -c 1025`
	res, err := nr.Run(context.Background(), config.HostConfig{
		Alias: "real", Hostname: host, Port: port, User: "u",
		KeyPath: writeTempKey(t), KnownHosts: kh,
	}, cmd, 2048)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !strings.Contains(res.Stdout, "line-200") {
		t.Errorf("expected newest line-200 in tail output, got tail=%q", res.Stdout)
	}
	if !strings.Contains(res.Stderr, "rlog-exit:0") {
		t.Errorf("expected rlog-exit:0 sentinel in stderr, got %q", res.Stderr)
	}
}

func TestMCPLatchWaitingCallTimeoutAndHostKeyChanged(t *testing.T) {
	srvCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, _ []byte) (*ssh.Permissions, error) {
			time.Sleep(400 * time.Millisecond)
			return nil, os.ErrPermission
		},
	}
	host, port, knownHosts, _ := startTestSSHServer(t, srvCfg)
	store := vault.NewMemoryStore()
	_ = store.Set("srv", "u", "wrong")
	nr := &NativeRunner{ConnectTimeout: 3 * time.Second, Vault: store, RejectFailedPasswords: true}
	hc := config.HostConfig{Alias: "srv", Hostname: host, Port: port, User: "u", UseKeyring: true, KnownHosts: knownHosts}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = nr.Run(context.Background(), hc, "uptime", 1024)
	}()
	time.Sleep(30 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, err := nr.Run(ctx, hc, "uptime", 1024)
	if err == nil {
		t.Errorf("expected waiting call to time out on ctx.Done()")
	}
	wg.Wait()

	// Host key type changed: server offers ECDSA, known_hosts has only ED25519.
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSigner, _ := ssh.NewSignerFromKey(ecPriv)
	_, edSigner, _ := generateTestEd25519(t, "")
	ecHost, ecPort, _, _ := startTestSSHServer(t, &ssh.ServerConfig{NoClientAuth: true}, ecSigner)
	addr := net.JoinHostPort(ecHost, strconv.Itoa(ecPort))
	khMismatch := filepath.Join(t.TempDir(), "kh_mismatch")
	_ = os.WriteFile(khMismatch, []byte(knownhosts.Line([]string{knownhosts.Normalize(addr)}, edSigner.PublicKey())+"\n"), 0o600)
	_, err = nr.OpenSession(context.Background(), config.HostConfig{
		Alias: "changed", Hostname: ecHost, Port: ecPort, User: "u",
		KeyPath: writeTempKey(t), KnownHosts: khMismatch,
	})
	if err == nil || !strings.Contains(err.Error(), "host key type changed") {
		t.Errorf("expected 'host key type changed' error, got %v", err)
	}
}

func TestTrustOnFirstUseRejectsUnknownCertificate(t *testing.T) {
	_, caSigner, _ := generateTestEd25519(t, "")
	_, hostSigner, _ := generateTestEd25519(t, "")
	cert := &ssh.Certificate{
		Key:             hostSigner.PublicKey(),
		CertType:        ssh.HostCert,
		ValidPrincipals: []string{"127.0.0.1"},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("SignCert: %v", err)
	}
	prompted := false
	kh := filepath.Join(t.TempDir(), "nonexistent_kh")
	cb, err := TrustOnFirstUseCallback(kh, "", func(_, _ string) (bool, error) {
		prompted = true
		return true, nil
	}, true)
	if err != nil {
		t.Fatalf("TrustOnFirstUseCallback: %v", err)
	}
	err = cb("127.0.0.1:22", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 22}, cert)
	if err == nil || !strings.Contains(err.Error(), "certificate") || prompted {
		t.Fatalf("expected unknown host certificate rejected without prompt, got err=%v prompted=%v", err, prompted)
	}
}

func TestNativeRunnerDialTimeoutNamesConnectTimeout(t *testing.T) {
	// Use a local closed-loop listener that never completes handshake with a tiny ConnectTimeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		time.Sleep(2 * time.Second)
	}()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	kh := filepath.Join(t.TempDir(), "kh")
	_ = os.WriteFile(kh, nil, 0o600)

	nr := &NativeRunner{ConnectTimeout: 120 * time.Millisecond}
	_, err = nr.OpenSession(context.Background(), config.HostConfig{
		Alias: "slow", Hostname: host, Port: port, User: "u",
		KeyPath: writeTempKey(t), KnownHosts: kh,
	})
	if err == nil || !strings.Contains(err.Error(), "connect_timeout") {
		t.Fatalf("expected connect_timeout message on handshake timeout, got %v", err)
	}
}
