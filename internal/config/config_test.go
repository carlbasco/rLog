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
		{"missing allowed_paths", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n"},
		{"wildcard allowed_paths", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log/*]\n"},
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
		{"unknown profile", "hosts:\n  h1:\n    profile: missing\n    hostname: 1.2.3.4\n"},
		{"use_keyring with use_system_ssh", "hosts:\n  h1:\n    use_system_ssh: true\n    use_keyring: true\n    ssh_alias: box\n    allowed_paths: [/var/log]\n"},
		{"use_vault_key with use_system_ssh", "hosts:\n  h1:\n    use_system_ssh: true\n    use_vault_key: true\n    ssh_alias: box\n    allowed_paths: [/var/log]\n"},
		{"invalid allowed_users leading dash", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: logreader\n    allowed_users: [-root]\n    allowed_paths: [/var/log]\n"},
		{"invalid allowed_users whitespace", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: logreader\n    allowed_users: [bad user]\n    allowed_paths: [/var/log]\n"},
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

func TestParseProfilesAndOverrides(t *testing.T) {
	raw := []byte(`
profiles:
  web:
    port: 2222
    user: logreader
    allowed_users: [logreader, appuser]
    use_agent: true
    allowed_paths: [/var/log/nginx]
    allowed_units: [nginx.service]
hosts:
  web-1:
    profile: web
    hostname: 10.0.1.11
  web-2:
    profile: web
    hostname: 10.0.1.12
    user: customuser
    use_agent: false
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	w1 := cfg.Hosts["web-1"]
	if w1.Port != 2222 || w1.User != "logreader" || !w1.UseAgent || len(w1.AllowedPaths) != 1 || len(w1.AllowedUsers) != 2 {
		t.Errorf("unexpected web-1: %+v", w1)
	}
	w2 := cfg.Hosts["web-2"]
	if w2.User != "customuser" || w2.UseAgent || w2.Port != 2222 {
		t.Errorf("expected web-2 override to keep profile port and override user/use_agent, got %+v", w2)
	}
}

func TestUpsertHost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nested", "config.yaml")
	if err := UpsertHost(p, "prod-1", HostConfig{
		Hostname:     "10.0.1.20",
		Port:         22,
		User:         "logreader",
		KeyPath:      "/home/test/.ssh/rlog_ed25519",
		AllowedPaths: []string{"/var/log"},
	}); err != nil {
		t.Fatalf("UpsertHost create failed: %v", err)
	}
	if err := UpsertHost(p, "prod-2", HostConfig{
		Hostname:     "10.0.1.21",
		Port:         2222,
		User:         "logreader",
		UseKeyring:   true,
		AllowedPaths: []string{"/var/log/nginx"},
	}); err != nil {
		t.Fatalf("UpsertHost append failed: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load after UpsertHost failed: %v", err)
	}
	if got := cfg.Hosts["prod-2"]; !got.UseKeyring || got.Port != 2222 {
		t.Errorf("unexpected loaded config: %+v", cfg.Hosts)
	}
}

func TestUpsertPreservesCommentsAndUseAgentFalse(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	initial := `# top comment
defaults:
  max_lines: 150
profiles:
  web:
    use_agent: true
    allowed_paths: [/var/log]
hosts:
  existing:
    profile: web
    hostname: 10.0.1.10
    user: logreader
    use_agent: false
`
	if err := os.WriteFile(p, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}
	if err := UpsertHost(p, "added", HostConfig{
		Hostname:     "10.0.1.11",
		Port:         22,
		User:         "logreader",
		AllowedPaths: []string{"/var/log"},
	}); err != nil {
		t.Fatalf("UpsertHost failed: %v", err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read updated config: %v", err)
	}
	if !strings.Contains(string(raw), "# top comment") {
		t.Errorf("expected comment to be preserved, got:\n%s", raw)
	}
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse updated config failed: %v", err)
	}
	if cfg.Hosts["existing"].UseAgent {
		t.Errorf("expected existing.use_agent=false to be preserved")
	}
	if !HostExists(p, "added") || HostExists(p, "nope") {
		t.Errorf("HostExists returned unexpected result")
	}

	removed, err := RemoveHost(p, "added")
	if err != nil || removed.Alias != "added" {
		t.Fatalf("RemoveHost failed: (%+v, %v)", removed, err)
	}
	if HostExists(p, "added") {
		t.Errorf("expected host 'added' to be removed")
	}
}

func TestEmptyHostsAllowed(t *testing.T) {
	cfg, err := Parse([]byte("defaults:\n  max_lines: 100\nhosts: {}\n"))
	if err != nil {
		t.Fatalf("expected empty hosts to parse cleanly, got %v", err)
	}
	if len(cfg.Hosts) != 0 {
		t.Errorf("expected 0 hosts, got %d", len(cfg.Hosts))
	}
}

func TestDefaultsAllowedPathsAndPlaceholders(t *testing.T) {
	raw := []byte(`
defaults:
  allowed_paths:
    - /var/{host}/logs
profiles:
  shared:
    hostname: 10.0.1.20
    key_path: ~/.ssh/rlog_ed25519
    allowed_paths:
      - /var/{user}/logs
hosts:
  alpha:
    hostname: 10.0.1.10
    user: logreader
  box-web:
    profile: shared
    user: web
  box-api:
    profile: shared
    user: api
    allowed_paths:
      - /srv/api/logs
`)
	cfg, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if got := cfg.Hosts["alpha"].AllowedPaths; len(got) != 1 || got[0] != "/var/alpha/logs" {
		t.Errorf("alpha allowed_paths = %v, want [/var/alpha/logs]", got)
	}
	web := cfg.Hosts["box-web"]
	if web.Hostname != "10.0.1.20" || len(web.AllowedPaths) != 1 || web.AllowedPaths[0] != "/var/{user}/logs" {
		t.Errorf("expected {user} preserved before ExpandAllowedPaths, got %+v", web)
	}
	if expanded, err := web.ExpandAllowedPaths("web"); err != nil || len(expanded) != 1 || expanded[0] != "/var/web/logs" {
		t.Errorf("ExpandAllowedPaths(web) = (%v, %v), want [/var/web/logs]", expanded, err)
	}
	if expanded, err := web.ExpandAllowedPaths("billing"); err != nil || len(expanded) != 1 || expanded[0] != "/var/billing/logs" {
		t.Errorf("ExpandAllowedPaths(billing) = (%v, %v), want [/var/billing/logs]", expanded, err)
	}
	if _, err := web.ExpandAllowedPaths(".."); !IsConfigError(err) {
		t.Errorf("expected ConfigError for traversal via ExpandAllowedPaths, got %v", err)
	}
	if got := cfg.Hosts["box-api"].AllowedPaths; len(got) != 1 || got[0] != "/srv/api/logs" {
		t.Errorf("box-api allowed_paths = %v, want [/srv/api/logs]", got)
	}

	// Placeholder expansion that yields traversal must fail validation.
	bad := []byte(`
hosts:
  "..":
    hostname: 10.0.1.10
    user: web
    allowed_paths:
      - /var/{host}/logs
`)
	if _, err := Parse(bad); !IsConfigError(err) {
		t.Errorf("expected ConfigError for traversal via {host}, got %v", err)
	}

	// Empty {user} placeholder must fail closed instead of widening /var/{user} to /var/.
	emptyUser := []byte(`
hosts:
  sys:
    use_system_ssh: true
    ssh_alias: sys-box
    allowed_paths:
      - /var/{user}
`)
	if _, err := Parse(emptyUser); !IsConfigError(err) {
		t.Errorf("expected ConfigError for empty {user} placeholder, got %v", err)
	}

	// Invalid user on use_system_ssh host must be rejected.
	badSysUser := []byte(`
hosts:
  sys:
    use_system_ssh: true
    ssh_alias: sys-box
    user: -oProxyCommand=id
    allowed_paths:
      - /var/log
`)
	if _, err := Parse(badSysUser); !IsConfigError(err) {
		t.Errorf("expected ConfigError for invalid user on use_system_ssh host, got %v", err)
	}
}

func TestUseVaultKeyAndLoadRawHost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	raw := `profiles:
  vaulted:
    use_vault_key: true
    allowed_paths:
      - /var/log/app
hosts:
  srv1:
    profile: vaulted
    hostname: 10.0.1.5
    user: reader
`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Hosts["srv1"].UseVaultKey {
		t.Errorf("expected srv1 to inherit use_vault_key=true")
	}

	rawHost, ok, err := LoadRawHost(p, "srv1")
	if err != nil || !ok {
		t.Fatalf("LoadRawHost = (%+v, %v, %v)", rawHost, ok, err)
	}
	if rawHost.Profile != "vaulted" || rawHost.Hostname != "10.0.1.5" {
		t.Errorf("unexpected rawHost: %+v", rawHost)
	}
	if _, ok, err = LoadRawHost(p, "missing"); err != nil || ok {
		t.Errorf("expected missing host to return ok=false, err=nil; got ok=%v, err=%v", ok, err)
	}
}
