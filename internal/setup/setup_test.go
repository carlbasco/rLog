package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rlog", "config.yaml")
	if err := InitConfig(p, false); err != nil {
		t.Fatalf("InitConfig failed: %v", err)
	}
	if err := InitConfig(p, false); err == nil {
		t.Fatal("expected error when file already exists without --force")
	}
	if err := InitConfig(p, true); err != nil {
		t.Fatalf("InitConfig --force failed: %v", err)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	if !strings.Contains(string(data), "defaults:") {
		t.Errorf("starter config missing defaults section")
	}
}

func TestEnsureEd25519Key(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), ".ssh", "rlog_ed25519")
	pub1, created1, err := EnsureEd25519Key(keyPath)
	if err != nil {
		t.Fatalf("EnsureEd25519Key create failed: %v", err)
	}
	if !created1 {
		t.Fatal("expected created=true on first run")
	}
	if !strings.HasPrefix(pub1, "ssh-ed25519 ") {
		t.Errorf("unexpected public key format: %q", pub1)
	}

	pub2, created2, err := EnsureEd25519Key(keyPath)
	if err != nil {
		t.Fatalf("EnsureEd25519Key reuse failed: %v", err)
	}
	if created2 {
		t.Fatal("expected created=false on second run")
	}
	if pub2 != pub1 {
		t.Errorf("expected reused key %q, got %q", pub1, pub2)
	}
}
