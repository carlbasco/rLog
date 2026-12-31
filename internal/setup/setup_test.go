package setup

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"rlog/internal/policy"
	"rlog/internal/sshclient"
)

func TestGenerateVaultEd25519Key(t *testing.T) {
	privPEM, restrictedLine, keyBlob, label, err := GenerateVaultEd25519Key("prod api")
	if err != nil {
		t.Fatalf("GenerateVaultEd25519Key: %v", err)
	}
	if !strings.HasPrefix(label, "rlog:prod-api@") {
		t.Errorf("unexpected label: %q", label)
	}
	if !strings.HasPrefix(keyBlob, "ssh-ed25519 ") {
		t.Errorf("unexpected keyBlob: %q", keyBlob)
	}
	wantPrefix := "no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding " + keyBlob + " " + label
	if restrictedLine != wantPrefix {
		t.Errorf("restrictedLine = %q, want %q", restrictedLine, wantPrefix)
	}
	if len(privPEM) > 2560 {
		t.Errorf("private PEM too large for Windows Credential Manager: %d bytes", len(privPEM))
	}
	signer, blob2, err := PublicKeyBlobFromPEM(privPEM)
	if err != nil || signer == nil || blob2 != keyBlob {
		t.Errorf("PublicKeyBlobFromPEM = (%v, %q, %v), want blob %q", signer != nil, blob2, err, keyBlob)
	}
}

func TestInspectKeyFile(t *testing.T) {
	dir := t.TempDir()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(priv, "plain")
	plainPath := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(plainPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write plain: %v", err)
	}
	needsPass, data, err := InspectKeyFile(plainPath)
	if err != nil || needsPass || len(data) == 0 {
		t.Errorf("plain InspectKeyFile = (%v, len=%d, %v)", needsPass, len(data), err)
	}

	encBlock, _ := ssh.MarshalPrivateKeyWithPassphrase(priv, "enc", []byte("pw123"))
	encPath := filepath.Join(dir, "id_enc")
	if err = os.WriteFile(encPath, pem.EncodeToMemory(encBlock), 0o600); err != nil {
		t.Fatalf("write enc: %v", err)
	}
	needsPass, encData, err := InspectKeyFile(encPath)
	if err != nil || !needsPass {
		t.Errorf("enc InspectKeyFile = (%v, %v), want (true, nil)", needsPass, err)
	}
	if _, err = ParseKeyBytes(encData, "pw123"); err != nil {
		t.Errorf("ParseKeyBytes with right passphrase failed: %v", err)
	}

	ppkPath := filepath.Join(dir, "id.ppk")
	if err = os.WriteFile(ppkPath, []byte("PuTTY-User-Key-File-3: ssh-ed25519\n"), 0o600); err != nil {
		t.Fatalf("write ppk: %v", err)
	}
	if _, _, err = InspectKeyFile(ppkPath); err == nil || !strings.Contains(err.Error(), "PuTTYgen") {
		t.Errorf("expected PuTTYgen error, got %v", err)
	}
}

func TestTrustOnFirstUseExpectedFingerprintAndRevoked(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	kh := filepath.Join(t.TempDir(), "known_hosts")
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222}

	cbBad, err := sshclient.TrustOnFirstUseCallback(kh, "SHA256:wrong", nil, true)
	if err != nil {
		t.Fatalf("TrustOnFirstUseCallback bad: %v", err)
	}
	if err = cbBad("127.0.0.1:2222", addr, signer.PublicKey()); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected fingerprint mismatch, got %v", err)
	}
	if _, statErr := os.Stat(kh); statErr == nil {
		t.Fatalf("expected known_hosts not to be created on fingerprint mismatch")
	}

	cbGood, err := sshclient.TrustOnFirstUseCallback(kh, fp, nil, true)
	if err != nil {
		t.Fatalf("TrustOnFirstUseCallback good: %v", err)
	}
	if err = cbGood("127.0.0.1:2222", addr, signer.PublicKey()); err != nil {
		t.Fatalf("expected matching fingerprint to succeed, got %v", err)
	}

	revokedKH := filepath.Join(t.TempDir(), "revoked_kh")
	line := "@revoked [127.0.0.1]:2222 " + string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	if err = os.WriteFile(revokedKH, []byte(line), 0o600); err != nil {
		t.Fatalf("write revoked known_hosts: %v", err)
	}
	prompted := false
	cbRev, err := sshclient.TrustOnFirstUseCallback(revokedKH, "", func(_, _ string) (bool, error) {
		prompted = true
		return true, nil
	}, true)
	if err != nil {
		t.Fatalf("TrustOnFirstUseCallback revoked: %v", err)
	}
	if err = cbRev("127.0.0.1:2222", addr, signer.PublicKey()); err == nil {
		t.Fatalf("expected revoked key to be rejected")
	}
	if prompted {
		t.Fatalf("must not prompt to trust a revoked host key")
	}
}

func TestVerifyRemotePathsIgnoresLoginBanner(t *testing.T) {
	execFn := func(_ context.Context, cmd string) (string, string, error) {
		switch {
		case strings.Contains(cmd, "$HOME"):
			return "Welcome banner!\n/home/logreader\n", "mesg: ttyname failed\n", nil
		case strings.HasPrefix(cmd, "realpath -e --"):
			return "Welcome banner!\n/var/log/app\n", "setlocale: warning\n", nil
		case strings.HasPrefix(cmd, "test -r "):
			return "", "", nil
		default:
			return "", "", nil
		}
	}
	home, checks, err := VerifyRemotePaths(context.Background(), execFn, []string{"/var/log/app"}, "srv", "logreader")
	if err != nil {
		t.Fatalf("VerifyRemotePaths failed: %v", err)
	}
	if home != "/home/logreader" || len(checks) != 1 || checks[0].Resolved != "/var/log/app" {
		t.Errorf("got home=%q checks=%+v", home, checks)
	}
}

func TestShellCommandsExecuteInBinShAndSymlinkAuthorizedKeys(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}

	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	realDir := filepath.Join(t.TempDir(), "real-keys")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real-keys: %v", err)
	}
	targetBlob := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItarget"
	keepLine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIkeep other@host\n"
	targetLine := `no-pty,from="1.2.3.4, 5.6.7.8" ` + targetBlob + " rlog:test@pc\n"
	realAK := filepath.Join(realDir, "authorized_keys")
	linkAK := filepath.Join(sshDir, "authorized_keys")

	runSh := func(script string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "/bin/sh", "-c", script)
		c.Env = append(os.Environ(), "HOME="+home)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("sh failed for %q: %v (%s)", script, err, out)
		}
	}

	runSh(removeAuthorizedKeyCmd(targetBlob))

	if err := os.WriteFile(realAK, []byte(keepLine+targetLine), 0o600); err != nil {
		t.Fatalf("write real authorized_keys: %v", err)
	}
	if err := os.Symlink(realAK, linkAK); err != nil {
		t.Fatalf("symlink authorized_keys: %v", err)
	}
	runSh(removeAuthorizedKeyCmd(targetBlob))

	info, err := os.Lstat(linkAK)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected authorized_keys symlink to be preserved, got %v (err=%v)", info, err)
	}
	got, err := os.ReadFile(realAK)
	if err != nil {
		t.Fatalf("read real authorized_keys: %v", err)
	}
	if string(got) != keepLine {
		t.Errorf("authorized_keys = %q, want %q", string(got), keepLine)
	}
	realInfo, err := os.Stat(realAK)
	if err != nil || realInfo.Mode().Perm() != 0o600 {
		t.Errorf("authorized_keys mode = %v, want 0600", realInfo.Mode().Perm())
	}

	runSh("test -d " + policy.ShellQuote(sshDir))
	runSh("test -f " + policy.ShellQuote(realAK))
	runSh("test -r " + policy.ShellQuote(realAK))
}

func TestDialKeyFingerprintRetryAndSingleKeyMismatch(t *testing.T) {
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSigner, _ := ssh.NewSignerFromKey(ecPriv)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edSigner, _ := ssh.NewSignerFromKey(edPriv)
	edFP := ssh.FingerprintSHA256(edSigner.PublicKey())

	srvCfg := &ssh.ServerConfig{NoClientAuth: true}
	srvCfg.AddHostKey(ecSigner)
	srvCfg.AddHostKey(edSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				sConn, _, reqs, hsErr := ssh.NewServerConn(conn, srvCfg)
				if hsErr != nil {
					return
				}
				defer func() { _ = sConn.Close() }()
				ssh.DiscardRequests(reqs)
			}(c)
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	_, clientPriv, _ := ed25519.GenerateKey(rand.Reader)
	clientSigner, _ := ssh.NewSignerFromKey(clientPriv)

	kh := filepath.Join(t.TempDir(), "known_hosts")
	c, err := DialKey(context.Background(), host, port, "u", clientSigner, kh, edFP, nil, Timeouts{Connect: 3 * time.Second, Cmd: 3 * time.Second})
	if err != nil {
		t.Fatalf("expected --fingerprint retry to match ED25519 host key, got %v", err)
	}
	_ = c.Close()

	kh2 := filepath.Join(t.TempDir(), "known_hosts_bad")
	_, err = DialKey(context.Background(), host, port, "u", clientSigner, kh2, "SHA256:badfingerprint", nil, Timeouts{Connect: 3 * time.Second, Cmd: 3 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected fingerprint mismatch error instead of no common algorithm, got %v", err)
	}
}
