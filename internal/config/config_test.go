package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseValidAndDefaults(t *testing.T) {
	raw := []byte(`
hosts:
  prod-api:
    hostname: 10.0.1.20
    user: logreader
    key_path: ~/.ssh/id_ed25519
    allowed_paths:
      - /var/log/nginx
    allowed_units:
      - nginx.service
  staging:
    use_system_ssh: true
    ssh_alias: staging-box
    allowed_paths:
      - /var/log
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Defaults.ConnectTimeout != 5*time.Second {
		t.Errorf("got connect_timeout=%v, want 5s", cfg.Defaults.ConnectTimeout)
	}
	if cfg.Defaults.CmdTimeout != 15*time.Second {
		t.Errorf("got cmd_timeout=%v, want 15s", cfg.Defaults.CmdTimeout)
	}
	if cfg.Defaults.MaxLines != 200 {
		t.Errorf("got max_lines=%d, want 200", cfg.Defaults.MaxLines)
	}
	if cfg.Defaults.MaxBytes != 65536 {
		t.Errorf("got max_bytes=%d, want 65536", cfg.Defaults.MaxBytes)
	}
	if !cfg.Defaults.RedactEnabled() {
		t.Errorf("expected redact_secrets default to be true")
	}
	if len(cfg.RedactPatterns) != len(DefaultRedactPatterns) {
		t.Errorf("got %d redact patterns, want %d", len(cfg.RedactPatterns), len(DefaultRedactPatterns))
	}

	prod := cfg.Hosts["prod-api"]
	if prod.Port != 22 {
		t.Errorf("got port=%d, want 22", prod.Port)
	}
	if strings.HasPrefix(prod.KeyPath, "~/") {
		t.Errorf("expected key_path to expand ~/, got %q", prod.KeyPath)
	}
	if prod.KnownHosts == "" || strings.HasPrefix(prod.KnownHosts, "~/") {
		t.Errorf("expected known_hosts default expanded, got %q", prod.KnownHosts)
	}
}

func TestParseRedactDisabled(t *testing.T) {
	raw := []byte(`
defaults:
  redact_secrets: false
hosts:
  staging:
    use_system_ssh: true
    ssh_alias: staging-box
    allowed_paths:
      - /var/log
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Defaults.RedactEnabled() {
		t.Errorf("expected redact_secrets=false")
	}
	if len(cfg.RedactPatterns) != 0 {
		t.Errorf("expected no default redact patterns when disabled, got %d", len(cfg.RedactPatterns))
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"invalid yaml", "hosts: ["},
		{"no hosts", "defaults:\n  max_lines: 100\n"},
		{"missing allowed_paths", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n"},
		{"relative allowed_paths", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [var/log]\n"},
		{"missing hostname", "hosts:\n  h1:\n    user: u\n    allowed_paths: [/var/log]\n"},
		{"missing user", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    allowed_paths: [/var/log]\n"},
		{"missing ssh_alias", "hosts:\n  h1:\n    use_system_ssh: true\n    allowed_paths: [/var/log]\n"},
		{"invalid port", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    port: 70000\n    allowed_paths: [/var/log]\n"},
		{"root allowed_paths", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/]\n"},
		{"double slash root", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [//]\n"},
		{"dot root", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/.]\n"},
		{"dot slash root", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/./]\n"},
		{"dotdot allowed_paths", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log/../etc]\n"},
		{"unit leading dash", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n    allowed_units: [-f]\n"},
		{"empty unit", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n    allowed_units: [\"\"]\n"},
		{"ssh_alias leading dash", "hosts:\n  h1:\n    use_system_ssh: true\n    ssh_alias: -oProxyCommand=id\n    allowed_paths: [/var/log]\n"},
		{"negative max_bytes", "defaults:\n  max_bytes: -1\nhosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n"},
		{"negative max_lines", "defaults:\n  max_lines: -5\nhosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n"},
		{"negative cmd_timeout", "defaults:\n  cmd_timeout: -1s\nhosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n"},
		{"negative connect_timeout", "defaults:\n  connect_timeout: -1s\nhosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !IsConfigError(err) {
				t.Errorf("expected ConfigError, got %T: %v", err, err)
			}
		})
	}
}

func TestResolvePathPrecedence(t *testing.T) {
	t.Setenv(EnvConfigPath, "/tmp/env-config.yaml")

	got, err := ResolvePath("/tmp/explicit.yaml")
	if err != nil {
		t.Fatalf("ResolvePath explicit failed: %v", err)
	}
	if got != "/tmp/explicit.yaml" {
		t.Errorf("got %q, want /tmp/explicit.yaml", got)
	}

	got, err = ResolvePath("")
	if err != nil {
		t.Fatalf("ResolvePath env failed: %v", err)
	}
	if got != "/tmp/env-config.yaml" {
		t.Errorf("got %q, want /tmp/env-config.yaml", got)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	content := `
defaults:
  audit_log: ` + filepath.Join(dir, "audit.log") + `
hosts:
  box:
    use_system_ssh: true
    ssh_alias: box-alias
    allowed_paths:
      - /var/log
`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Defaults.AuditLog != filepath.Join(dir, "audit.log") {
		t.Errorf("unexpected audit_log: %q", cfg.Defaults.AuditLog)
	}
}
