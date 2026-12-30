package setup

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"rlog/internal/policy"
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

func TestTrustOnFirstUseExpectedFingerprint(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	fp := ssh.FingerprintSHA256(signer.PublicKey())

	kh := filepath.Join(t.TempDir(), "known_hosts")
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 2222}

	cbBad, err := trustOnFirstUseCallback(kh, "SHA256:wrong", nil)
	if err != nil {
		t.Fatalf("trustOnFirstUseCallback bad: %v", err)
	}
	if err = cbBad("127.0.0.1:2222", addr, signer.PublicKey()); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected fingerprint mismatch, got %v", err)
	}

	cbGood, err := trustOnFirstUseCallback(kh, fp, nil)
	if err != nil {
		t.Fatalf("trustOnFirstUseCallback good: %v", err)
	}
	if err = cbGood("127.0.0.1:2222", addr, signer.PublicKey()); err != nil {
		t.Fatalf("expected matching fingerprint to succeed, got %v", err)
	}
}

func TestRemoveAuthorizedKeyCmdUsesTempFileAndAwk(t *testing.T) {
	cmd := removeAuthorizedKeyCmd("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest")
	if !strings.Contains(cmd, "mktemp ~/.ssh/.rlog_ak.XXXXXX") {
		t.Errorf("expected mktemp atomic rewrite, got %q", cmd)
	}
	if !strings.Contains(cmd, "awk -v k=") {
		t.Errorf("expected awk exact token match, got %q", cmd)
	}
	if !strings.Contains(cmd, `mv "$tmp" ~/.ssh/authorized_keys`) {
		t.Errorf("expected atomic mv, got %q", cmd)
	}
}

func TestShellCommandsExecuteInBinSh(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh test")
	}

	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	targetBlob := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItarget"
	keepLine := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIkeep other@host\n"
	targetLine := `no-pty,from="1.2.3.4, 5.6.7.8" ` + targetBlob + " rlog:test@pc\n"
	akPath := filepath.Join(sshDir, "authorized_keys")

	runSh := func(script string) {
		t.Helper()
		c := exec.Command("/bin/sh", "-c", script)
		c.Env = append(os.Environ(), "HOME="+home)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("sh failed for %q: %v (%s)", script, err, out)
		}
	}

	runSh(removeAuthorizedKeyCmd(targetBlob))

	if err := os.WriteFile(akPath, []byte(keepLine+targetLine), 0o600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}
	runSh(removeAuthorizedKeyCmd(targetBlob))
	got, err := os.ReadFile(akPath)
	if err != nil {
		t.Fatalf("read authorized_keys: %v", err)
	}
	if string(got) != keepLine {
		t.Errorf("authorized_keys = %q, want %q", string(got), keepLine)
	}
	info, err := os.Stat(akPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("authorized_keys mode = %v, want 0600", info.Mode().Perm())
	}

	runSh("test -d " + policy.ShellQuote(sshDir))
	runSh("test -f " + policy.ShellQuote(akPath))
	runSh("test -r " + policy.ShellQuote(akPath))
}
