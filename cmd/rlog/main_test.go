package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"rlog/internal/config"
	"rlog/internal/setup"
	"rlog/internal/vault"
)

func testIO(input string) (addIO, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return addIO{
		in:             bufio.NewReader(strings.NewReader(input)),
		out:            &out,
		errOut:         &errOut,
		requireTTY:     func(string) error { return nil },
		promptPassword: func(string) (string, error) { return "pass2", nil },
	}, &out, &errOut
}

func writeEncryptedKey(t *testing.T, dir, name, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	block, err := ssh.MarshalPrivateKeyWithPassphrase(priv, name, []byte(passphrase))
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	p := filepath.Join(dir, name)
	if err = os.WriteFile(p, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return p
}

func TestRemoveLeavesUserKeyNamedRlogEd25519Untouched(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "rlog_ed25519")
	pubPath := keyPath + ".pub"
	if err := os.WriteFile(keyPath, []byte("PRIVATE"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if err := os.WriteFile(pubPath, []byte("PUBLIC"), 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}

	cfgPath := filepath.Join(dir, "config.yaml")
	cfgYAML := "hosts:\n  srv:\n    hostname: 127.0.0.1\n    user: u\n    key_path: " + keyPath + "\n    allowed_paths: [/var/log]\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	store := vault.NewMemoryStore()
	ioh, out, _ := testIO("")
	if err := runRemoveServer(context.Background(), cfgPath, "srv", false, store, ioh); err != nil {
		t.Fatalf("runRemoveServer failed: %v", err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Errorf("user key %s was deleted!", keyPath)
	}
	if _, err := os.Stat(pubPath); err != nil {
		t.Errorf("user pub key %s was deleted!", pubPath)
	}
	if !strings.Contains(out.String(), "left untouched") {
		t.Errorf("expected note explaining key was left untouched, got %q", out.String())
	}
}

func TestCleanupPreviousLoginPreservesNewPassphraseOnKeySwitch(t *testing.T) {
	dir := t.TempDir()
	keyA := writeEncryptedKey(t, dir, "key_a", "pass1")
	keyB := writeEncryptedKey(t, dir, "key_b", "pass2")

	store := vault.NewMemoryStore()
	if err := store.SetKind("srv", "u", vault.KindPassphrase, "pass2"); err != nil {
		t.Fatalf("set passphrase: %v", err)
	}
	var errOut bytes.Buffer
	prev := config.HostConfig{Alias: "srv", User: "u", KeyPath: keyA}
	next := config.HostConfig{Alias: "srv", User: "u", KeyPath: keyB}

	cleanupPreviousLogin(context.Background(), "srv", prev, next, "", true, setup.Timeouts{}, store, &errOut)
	got, err := store.GetKind("srv", "u", vault.KindPassphrase)
	if err != nil || got != "pass2" {
		t.Fatalf("RLOG-004: new passphrase was deleted! got (%q, %v)", got, err)
	}

	// Switching to an unencrypted key (savedPassphrase=false) must clean up the old passphrase.
	cleanupPreviousLogin(context.Background(), "srv", prev, next, "", false, setup.Timeouts{}, store, &errOut)
	if _, err = store.GetKind("srv", "u", vault.KindPassphrase); err == nil {
		t.Fatalf("expected old passphrase to be deleted when no new passphrase was saved")
	}
}

func TestDetermineAddAuthModePreservesExistingLogin(t *testing.T) {
	if got := determineAddAuthMode(addOpts{pathsSet: true}, true, config.HostConfig{UseSystemSSH: true}); got != "system_ssh" {
		t.Errorf("got %q, want system_ssh", got)
	}
	if got := determineAddAuthMode(addOpts{pathsSet: true}, true, config.HostConfig{UseVaultKey: true}); got != "ssh" {
		t.Errorf("got %q, want ssh", got)
	}
	if got := determineAddAuthMode(addOpts{pathsSet: true}, true, config.HostConfig{KeyPath: "/tmp/id"}); got != "key" {
		t.Errorf("got %q, want key", got)
	}
	if got := determineAddAuthMode(addOpts{auth: "vault", authSet: true}, true, config.HostConfig{KeyPath: "/tmp/id"}); got != "vault" {
		t.Errorf("got %q, want vault", got)
	}
}

func TestAddSystemSSHRejectsHostOrAuthFlags(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := "hosts:\n  staging:\n    use_system_ssh: true\n    ssh_alias: stage-box\n    allowed_paths: [/var/log]\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store := vault.NewMemoryStore()
	store.AvailableErr = os.ErrNotExist // must not fail when editing use_system_ssh
	ioh, _, _ := testIO("y\n")
	err := runAddServer(context.Background(), cfgPath, addOpts{name: "staging", host: "10.0.0.1"}, store, ioh)
	if err == nil || !strings.Contains(err.Error(), "only --path and --service") {
		t.Fatalf("expected restriction error for use_system_ssh host, got %v", err)
	}
}

func TestStripTerminalControlCodes(t *testing.T) {
	in := "ok\x1b[31mRED\x1b[0m\rspoof\x07\tend\n"
	want := "okREDspoof\tend\n"
	if got := stripTerminalControlCodes(in); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestAddRefusesCaseInsensitiveDuplicateAlias(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := "hosts:\n  Prod:\n    hostname: 10.0.0.1\n    user: u\n    allowed_paths: [/var/log]\n"
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	store := vault.NewMemoryStore()
	ioh, _, _ := testIO("")
	err := runAddServer(context.Background(), cfgPath, addOpts{name: "prod"}, store, ioh)
	if err == nil || !strings.Contains(err.Error(), "case-insensitive") {
		t.Fatalf("expected case-insensitive conflict error, got %v", err)
	}
}

func TestDiagnoseSSHLoginErrWrongPasswordNot2FA(t *testing.T) {
	err := errors.New("ssh: unable to authenticate, attempted methods [none password keyboard-interactive], no supported methods remain")
	got := diagnoseSSHLoginErr(err)
	if strings.Contains(strings.ToLower(got), "second-factor") || strings.Contains(strings.ToLower(got), "2fa") {
		t.Fatalf("ordinary wrong password misdiagnosed as 2FA: %q", got)
	}
	if !strings.Contains(got, "wrong password") {
		t.Fatalf("expected wrong password diagnosis, got %q", got)
	}
}

func TestBuildHostPatchDoesNotOverwriteAllowedPathsWhenUnset(t *testing.T) {
	prev := config.HostConfig{Hostname: "10.0.0.1", Port: 22, User: "u", AllowedPaths: []string{"/var/box/logs"}}
	services := []string{"nginx.service"}
	patch := buildHostPatch(true, false, "vault", "10.0.0.1", 22, "u", "~/.ssh/known_hosts", prev.AllowedPaths, false, services, true, "", config.HostConfig{Profile: "shared"}, prev)
	if patch.AllowedPaths != nil {
		t.Fatalf("expected AllowedPaths nil when --path not passed, got %+v", *patch.AllowedPaths)
	}
	if patch.AllowedServices == nil || len(*patch.AllowedServices) != 1 || (*patch.AllowedServices)[0] != "nginx.service" {
		t.Fatalf("expected AllowedServices set, got %+v", patch.AllowedServices)
	}
}

func TestBuildHostPatchAllowedServicesLifecycle(t *testing.T) {
	paths := []string{"/var/log"}
	newEmpty := buildHostPatch(false, true, "vault", "10.0.0.1", 22, "u", "~/.ssh/known_hosts", paths, true, nil, false, "", config.HostConfig{}, config.HostConfig{})
	if newEmpty.AllowedServices != nil {
		t.Fatalf("expected AllowedServices omitted on new host with no services, got %+v", *newEmpty.AllowedServices)
	}
	newWithServices := buildHostPatch(false, true, "vault", "10.0.0.1", 22, "u", "~/.ssh/known_hosts", paths, true, []string{"nginx.service"}, false, "", config.HostConfig{}, config.HostConfig{})
	if newWithServices.AllowedServices == nil || len(*newWithServices.AllowedServices) != 1 || (*newWithServices.AllowedServices)[0] != "nginx.service" {
		t.Fatalf("expected AllowedServices set on new host with services, got %+v", newWithServices.AllowedServices)
	}
	cleared := buildHostPatch(true, false, "vault", "10.0.0.1", 22, "u", "~/.ssh/known_hosts", paths, false, []string{}, true, "", config.HostConfig{Profile: "shared"}, config.HostConfig{Hostname: "10.0.0.1", Port: 22, User: "u", AllowedPaths: paths, AllowedServices: []string{"nginx.service"}})
	if cleared.AllowedServices == nil || len(*cleared.AllowedServices) != 0 {
		t.Fatalf("expected AllowedServices set to empty slice on explicit clear, got %+v", cleared.AllowedServices)
	}
}

func TestRunAddServerEndToEndKeySwitchRLOG004(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh end-to-end test")
	}
	dir := t.TempDir()
	logDir := filepath.Join(dir, "logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		t.Fatalf("mkdir logs: %v", err)
	}
	keyA := writeEncryptedKey(t, dir, "key_a", "passA")
	keyB := writeEncryptedKey(t, dir, "key_b", "passB")

	_, hostSigner, _ := generateHostSigner(t)
	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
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
								c := exec.Command("/bin/sh", "-c", payload.Cmd)
								c.Stdout = channel
								c.Stderr = channel.Stderr()
								code := 0
								if runErr := c.Run(); runErr != nil {
									var ee *exec.ExitError
									if errors.As(runErr, &ee) {
										code = ee.ExitCode()
									}
								}
								_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)}))
								return
							}
							_ = req.Reply(false, nil)
						}
					}(ch, chReqs)
				}
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cfgPath := filepath.Join(dir, "config.yaml")
	store := vault.NewMemoryStore()
	fp := ssh.FingerprintSHA256(hostSigner.PublicKey())
	t.Setenv("HOME", dir)

	iohA, _, _ := testIO("")
	iohA.promptPassword = func(string) (string, error) { return "passA", nil }
	err = runAddServer(context.Background(), cfgPath, addOpts{
		name: "srv", host: host, port: port, portSet: true, user: "u",
		paths: []string{logDir}, pathsSet: true, keyPath: keyA,
		fingerprint: fp, fingerprintSet: true,
	}, store, iohA)
	if err != nil {
		t.Fatalf("first runAddServer (keyA) failed: %v", err)
	}

	iohB, _, _ := testIO("y\n")
	iohB.promptPassword = func(string) (string, error) { return "passB", nil }
	err = runAddServer(context.Background(), cfgPath, addOpts{
		name: "srv", keyPath: keyB,
		fingerprint: fp, fingerprintSet: true,
	}, store, iohB)
	if err != nil {
		t.Fatalf("second runAddServer (keyB) failed: %v", err)
	}
	got, err := store.GetKind("srv", "u", vault.KindPassphrase)
	if err != nil || got != "passB" {
		t.Fatalf("RLOG-004 end-to-end: expected passB preserved in vault, got (%q, %v)", got, err)
	}
}

func generateHostSigner(t *testing.T) (ed25519.PrivateKey, ssh.Signer, []byte) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}
	block, _ := ssh.MarshalPrivateKey(priv, "host")
	return priv, signer, pem.EncodeToMemory(block)
}
