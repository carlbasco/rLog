package config

import (
	"os"
	"path/filepath"
	"runtime"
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
    allowed_services:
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
	if cfg.Defaults.ConnectTimeout != 10*time.Second {
		t.Errorf("got connect_timeout=%v, want 10s", cfg.Defaults.ConnectTimeout)
	}
	if cfg.Defaults.CmdTimeout != 45*time.Second {
		t.Errorf("got cmd_timeout=%v, want 45s", cfg.Defaults.CmdTimeout)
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

func TestParseRedactDisabledAndExtraPatterns(t *testing.T) {
	rawDisabled := []byte(`
defaults:
  redact_secrets: false
extra_redact_patterns:
  - 'session_id=\S+'
hosts:
  staging:
    use_system_ssh: true
    ssh_alias: staging-box
    allowed_paths:
      - /var/log
`)
	cfg, err := Parse(rawDisabled)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if cfg.Defaults.RedactEnabled() {
		t.Errorf("expected redact_secrets=false")
	}
	if len(cfg.RedactPatternSources()) != 0 {
		t.Errorf("expected no redact patterns when disabled, got %d", len(cfg.RedactPatternSources()))
	}

	rawExtraDefault := []byte(`
extra_redact_patterns:
  - 'session_id=\S+'
hosts:
  staging:
    use_system_ssh: true
    ssh_alias: staging-box
    allowed_paths: [/var/log]
`)
	cfg, err = Parse(rawExtraDefault)
	if err != nil {
		t.Fatalf("Parse extra default failed: %v", err)
	}
	sources := cfg.RedactPatternSources()
	if len(sources) != len(DefaultRedactPatterns)+1 {
		t.Fatalf("got %d sources, want %d", len(sources), len(DefaultRedactPatterns)+1)
	}
	if sources[len(sources)-1].Source != "extra_redact_patterns" {
		t.Errorf("last source = %q, want extra_redact_patterns", sources[len(sources)-1].Source)
	}

	rawExtraCustom := []byte(`
redact_patterns:
  - 'custom=\S+'
extra_redact_patterns:
  - 'session_id=\S+'
hosts:
  staging:
    use_system_ssh: true
    ssh_alias: staging-box
    allowed_paths: [/var/log]
`)
	cfg, err = Parse(rawExtraCustom)
	if err != nil {
		t.Fatalf("Parse extra custom failed: %v", err)
	}
	sources = cfg.RedactPatternSources()
	if len(sources) != 2 || sources[0].Source != "redact_patterns" || sources[1].Source != "extra_redact_patterns" {
		t.Errorf("unexpected sources: %+v", sources)
	}
}

func TestParseRejectsUnknownKeysAllowsXAndMerge(t *testing.T) {
	badCases := []struct {
		name string
		yaml string
		want string
	}{
		{"top-level typo", "redact_pattern: []\nhosts: {}\n", "redact_pattern"},
		{"defaults typo", "defaults:\n  cmd_timout: 10s\nhosts: {}\n", "cmd_timout"},
		{"profile typo", "profiles:\n  p:\n    badkey: 1\nhosts: {}\n", "badkey"},
		{"host typo", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_path: [/var/log]\n", "allowed_path"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml))
			if err == nil || !IsConfigError(err) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want ConfigError containing %q", err, tc.want)
			}
		})
	}

	goodMerge := []byte(`
x-base: &base
  port: 2222
  allowed_paths: [/var/log]
x-auth: &auth
  user: logreader
profiles:
  p:
    use_agent: true
hosts:
  h1:
    <<: [*base, *auth]
    profile: p
    hostname: 10.0.1.5
    use_agent: false
`)
	cfg, err := Parse(goodMerge)
	if err != nil {
		t.Fatalf("expected x- and sequence << merge to succeed, got %v", err)
	}
	h1 := cfg.Hosts["h1"]
	if h1.Port != 2222 || h1.User != "logreader" || h1.UseAgent {
		t.Errorf("unexpected merged host h1: %+v", h1)
	}
}

func TestPatchHostAndPreflightAndSymlink(t *testing.T) {
	dir := t.TempDir()
	realCfg := filepath.Join(dir, "real-config.yaml")
	initial := `# top comment
profiles:
  shared:
    hostname: 10.0.1.20
    port: 22
    user: logreader
    key_path: ~/.ssh/id_ed25519
    use_agent: true
    allowed_paths: [/var/log/app]
hosts:
  srv:
    profile: shared
    # host comment
    allowed_paths: [/var/log/old]
`
	if err := os.WriteFile(realCfg, []byte(initial), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}

	cfgLink := realCfg
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "config.yaml")
		if err := os.Symlink(realCfg, link); err == nil {
			cfgLink = link
		}
	}

	newPaths := []string{"/var/log/new"}
	if err := PatchHost(cfgLink, "srv", HostPatch{AllowedPaths: &newPaths}); err != nil {
		t.Fatalf("PatchHost failed: %v", err)
	}
	data, err := os.ReadFile(realCfg)
	if err != nil {
		t.Fatalf("read realCfg: %v", err)
	}
	text := string(data)
	if !strings.Contains(text, "profile: shared") || !strings.Contains(text, "# top comment") || !strings.Contains(text, "# host comment") {
		t.Errorf("PatchHost did not preserve profile/comments:\n%s", text)
	}
	if runtime.GOOS != "windows" {
		if info, sErr := os.Stat(realCfg); sErr == nil && info.Mode().Perm() != 0o600 {
			t.Errorf("config mode = %v, want 0600", info.Mode().Perm())
		}
	}

	emptyKey := ""
	tTrue := true
	fFalse := false
	if err = PatchHost(cfgLink, "srv", HostPatch{UseKeyring: &tTrue, KeyPath: &emptyKey, UseAgent: &fFalse}); err != nil {
		t.Fatalf("PatchHost override profile failed: %v", err)
	}
	cfg, err := Load(cfgLink)
	if err != nil {
		t.Fatalf("Load after override failed: %v", err)
	}
	srv := cfg.Hosts["srv"]
	if !srv.UseKeyring || srv.KeyPath != "" || srv.UseAgent {
		t.Errorf("expected explicit override to clear profile key_path and use_agent, got %+v", srv)
	}

	badPaths := []string{"/var/log/*"}
	if err = ValidatePatchHost(cfgLink, "srv", HostPatch{AllowedPaths: &badPaths}); err == nil {
		t.Errorf("expected ValidatePatchHost to reject wildcard allowed_paths")
	}
	if err = ValidateRemoveHost(cfgLink, "srv"); err != nil {
		t.Errorf("expected ValidateRemoveHost to succeed: %v", err)
	}

	if existing, clash, cErr := FindCaseInsensitiveAlias(cfgLink, "SRV"); cErr != nil || !clash || existing != "srv" {
		t.Errorf("FindCaseInsensitiveAlias = (%q, %v, %v), want (srv, true, nil)", existing, clash, cErr)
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
		{"dotdot allowed_paths", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log/../etc]\n"},
		{"service leading dash", "hosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n    allowed_services: [-f]\n"},
		{"ssh_alias leading dash", "hosts:\n  h1:\n    use_system_ssh: true\n    ssh_alias: -oProxyCommand=id\n    allowed_paths: [/var/log]\n"},
		{"negative cmd_timeout", "defaults:\n  cmd_timeout: -1s\nhosts:\n  h1:\n    hostname: 1.2.3.4\n    user: u\n    allowed_paths: [/var/log]\n"},
		{"unknown profile", "hosts:\n  h1:\n    profile: missing\n    hostname: 1.2.3.4\n"},
		{"use_keyring with use_system_ssh", "hosts:\n  h1:\n    use_system_ssh: true\n    use_keyring: true\n    ssh_alias: box\n    allowed_paths: [/var/log]\n"},
		{"use_vault_key with use_system_ssh", "hosts:\n  h1:\n    use_system_ssh: true\n    use_vault_key: true\n    ssh_alias: box\n    allowed_paths: [/var/log]\n"},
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

func TestUpsertHostAndRemoveHost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nested", "config.yaml")
	if err := UpsertHost(p, "prod-1", HostConfig{
		Hostname:     "10.0.1.20",
		Port:         22,
		User:         "logreader",
		KeyPath:      "/home/test/.ssh/id_ed25519",
		AllowedPaths: []string{"/var/log"},
	}); err != nil {
		t.Fatalf("UpsertHost create failed: %v", err)
	}
	if !HostExists(p, "prod-1") || HostExists(p, "nope") {
		t.Errorf("HostExists returned unexpected result")
	}
	if _, err := RemoveHost(p, "prod-1"); err != nil {
		t.Fatalf("RemoveHost failed: %v", err)
	}
	if HostExists(p, "prod-1") {
		t.Errorf("expected host removed")
	}
}

func TestAllowedServicesExplicitEmptyOverridesProfile(t *testing.T) {
	const base = `profiles:
  shared:
    hostname: server.example.test
    user: logreader
    allowed_paths: [/var/log/app]
    allowed_services: [nginx.service]
hosts:
  prod:
    profile: shared
`
	cases := []struct {
		name  string
		field string
		want  string
	}{
		{name: "omitted inherits", want: "nginx.service"},
		{name: "explicit empty denies", field: "    allowed_services: []\n"},
		{name: "explicit list overrides", field: "    allowed_services: [billing.service]\n", want: "billing.service"},
		{name: "merged empty denies", field: "    <<: {allowed_services: []}\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(base + tc.field))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			services := cfg.Hosts["prod"].AllowedServices
			if tc.want == "" {
				if len(services) != 0 {
					t.Fatalf("explicit empty allowlist inherited service access: %v", services)
				}
			} else if len(services) != 1 || services[0] != tc.want {
				t.Fatalf("allowed services = %v, want [%s]", services, tc.want)
			}
		})
	}

	t.Run("patch clear survives reload", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(cfgPath, []byte(base+"    allowed_services: [billing.service]\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		empty := []string{}
		if err := PatchHost(cfgPath, "prod", HostPatch{AllowedServices: &empty}); err != nil {
			t.Fatalf("PatchHost: %v", err)
		}
		cfg, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if services := cfg.Hosts["prod"].AllowedServices; len(services) != 0 {
			t.Fatalf("cleared allowlist restored profile service access: %v", services)
		}
		raw, exists, err := LoadRawHost(cfgPath, "prod")
		if err != nil || !exists || raw.Profile != "shared" {
			t.Fatalf("host profile was not preserved: (%+v, %t, %v)", raw, exists, err)
		}
		data, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read config: %v", err)
		}
		if !strings.Contains(string(data), "allowed_services: []") {
			t.Fatalf("clearing must persist an explicit empty sequence:\n%s", data)
		}
	})
}

func TestPatchRefusesAliasHost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	raw := `x-host: &h
  hostname: 10.0.1.10
  user: u
  allowed_paths: [/var/log]
hosts:
  srv: *h
`
	if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	paths := []string{"/var/log/new"}
	if err := ValidatePatchHost(p, "srv", HostPatch{AllowedPaths: &paths}); err == nil {
		t.Errorf("expected ValidatePatchHost to refuse YAML alias host")
	}
}
