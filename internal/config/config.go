package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"rlog/internal/redact"
)

const (
	DefaultConnectTimeout = 10 * time.Second
	DefaultCmdTimeout     = 45 * time.Second
	DefaultMaxLines       = 200
	DefaultMaxBytes       = 65536
	DefaultPort           = 22
	EnvConfigPath         = "RLOG_CONFIG"
)

// DefaultRedactPatterns preserve numeric grep match/context prefixes while masking
// secret fields, including fields at the start of subsequent output lines.
var DefaultRedactPatterns = []string{
	`(?i)(?P<prefix>bearer\s+)[a-z0-9\-._~+/]+=*`,
	`(?i)(?P<prefix>(?:api[_-]?key|token|secret(?:[_-]?access)?(?:[_-]?key)?|password|passwd|pwd)\\"\s*:\s*\\")(?:[^"\\\r\n]|\\\\\\"|\\[^"\r\n])*`,
	`(?i)(?P<prefix>[?&][a-z0-9_.-]*(?:api[_-]?key|token|secret(?:[_-]?access)?(?:[_-]?key)?|password|passwd|pwd)=)[^\s"'&#]+`,
	`(?im)(?P<prefix>(?:^|[\s(\[{,;]|(?:^|:)[0-9]+[:-])["']?[a-z0-9_.-]*?(?:api[_-]?key|token|secret(?:[_-]?access)?(?:[_-]?key)?|password|passwd|pwd)(?:["']\s*:[ \t]*|[ \t]*=[ \t]*|[ \t]*:[ \t]+))(?:"(?:\\.|[^"\\\r\n])*"?|'(?:\\.|[^'\\\r\n])*'?|[^\s"']+)`,
	`(?im)(?P<prefix>(?:^|[\s(\[{,;]|(?:^|:)[0-9]+[:-])(?:password|passwd|pwd):)(?:"(?:\\.|[^"\\\r\n])*"?|'(?:\\.|[^'\\\r\n])*'?|[^\s"']+)`,
	`(?i)(?P<prefix>\bauthorization["']?\s*[:=]\s*["']?basic\s+)[a-z0-9+/=]+`,
	`(?i)(?P<prefix>\b[a-z][a-z0-9+.-]*://[^\s:/@]*:)[^\s/@]+@`,
	`(?i)(?P<prefix><(?:api[_-]?key|token|secret|password|passwd|pwd)>)[^<\r\n]*`,
	`(?i)(?P<prefix>--(?:api[_-]?key|token|secret|password|passwd|pwd)[ =])(?:"[^"\r\n]*"?|'[^'\r\n]*'?|\S+)`,
	`AKIA[0-9A-Z]{16}`,
	`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`,
	`(?m)(?:^[A-Za-z0-9+/=]+\r?\n)+-----END [A-Z ]*PRIVATE KEY-----`,
}

const seedConfigYAML = `# rLog configuration (no passwords or private keys stored here).
# Use "rlog add" to onboard servers automatically.

defaults:
  connect_timeout: 10s
  cmd_timeout: 45s
  max_lines: 200
  max_bytes: 65536
  redact_secrets: true

hosts: {}
`

var (
	allowedRootKeys = map[string]bool{
		"defaults":              true,
		"redact_patterns":       true,
		"extra_redact_patterns": true,
		"profiles":              true,
		"hosts":                 true,
	}
	allowedDefaultsKeys = map[string]bool{
		"connect_timeout": true,
		"cmd_timeout":     true,
		"max_lines":       true,
		"max_bytes":       true,
		"redact_secrets":  true,
		"audit_log":       true,
		"allowed_paths":   true,
	}
	allowedProfileKeys = map[string]bool{
		"hostname":         true,
		"port":             true,
		"user":             true,
		"allowed_users":    true,
		"key_path":         true,
		"use_agent":        true,
		"use_keyring":      true,
		"use_vault_key":    true,
		"known_hosts":      true,
		"allowed_paths":    true,
		"allowed_services": true,
	}
	allowedHostKeys = map[string]bool{
		"profile":          true,
		"hostname":         true,
		"port":             true,
		"user":             true,
		"allowed_users":    true,
		"key_path":         true,
		"use_agent":        true,
		"use_keyring":      true,
		"use_vault_key":    true,
		"known_hosts":      true,
		"use_system_ssh":   true,
		"ssh_alias":        true,
		"allowed_paths":    true,
		"allowed_services": true,
	}
)

type ConfigError struct {
	Msg string
	Err error
}

func (e *ConfigError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("config error: %s: %v", e.Msg, e.Err)
	}
	return fmt.Sprintf("config error: %s", e.Msg)
}

func (e *ConfigError) Unwrap() error {
	return e.Err
}

func IsConfigError(err error) bool {
	var ce *ConfigError
	return errors.As(err, &ce)
}

type Config struct {
	Defaults            Defaults                 `yaml:"defaults"`
	RedactPatterns      []string                 `yaml:"redact_patterns,omitempty"`
	ExtraRedactPatterns []string                 `yaml:"extra_redact_patterns,omitempty"`
	Profiles            map[string]ProfileConfig `yaml:"profiles,omitempty"`
	Hosts               map[string]HostConfig    `yaml:"hosts"`

	customRedactPatterns bool
}

func (c *Config) RedactPatternSources() []redact.PatternSource {
	if !c.Defaults.RedactEnabled() {
		return nil
	}
	mainSrc := "built-in"
	if c.customRedactPatterns {
		mainSrc = "redact_patterns"
	}
	out := make([]redact.PatternSource, 0, len(c.RedactPatterns)+len(c.ExtraRedactPatterns))
	for _, p := range c.RedactPatterns {
		out = append(out, redact.PatternSource{Pattern: p, Source: mainSrc})
	}
	for _, p := range c.ExtraRedactPatterns {
		out = append(out, redact.PatternSource{Pattern: p, Source: "extra_redact_patterns"})
	}
	return out
}

type Defaults struct {
	ConnectTimeout time.Duration `yaml:"connect_timeout,omitempty"`
	CmdTimeout     time.Duration `yaml:"cmd_timeout,omitempty"`
	MaxLines       int           `yaml:"max_lines,omitempty"`
	MaxBytes       int64         `yaml:"max_bytes,omitempty"`
	RedactSecrets  *bool         `yaml:"redact_secrets,omitempty"`
	AuditLog       string        `yaml:"audit_log,omitempty"`
	AllowedPaths   []string      `yaml:"allowed_paths,omitempty"`
}

func (d Defaults) RedactEnabled() bool {
	if d.RedactSecrets == nil {
		return true
	}
	return *d.RedactSecrets
}

type ProfileConfig struct {
	Hostname        string   `yaml:"hostname,omitempty"`
	Port            int      `yaml:"port,omitempty"`
	User            string   `yaml:"user,omitempty"`
	AllowedUsers    []string `yaml:"allowed_users,omitempty"`
	KeyPath         string   `yaml:"key_path,omitempty"`
	UseAgent        *bool    `yaml:"use_agent,omitempty"`
	UseKeyring      *bool    `yaml:"use_keyring,omitempty"`
	UseVaultKey     *bool    `yaml:"use_vault_key,omitempty"`
	KnownHosts      string   `yaml:"known_hosts,omitempty"`
	AllowedPaths    []string `yaml:"allowed_paths,omitempty"`
	AllowedServices []string `yaml:"allowed_services,omitempty"`
}

type HostConfig struct {
	Alias           string   `yaml:"-"`
	DefaultUser     string   `yaml:"-"`
	Profile         string   `yaml:"profile,omitempty"`
	Hostname        string   `yaml:"hostname,omitempty"`
	Port            int      `yaml:"port,omitempty"`
	User            string   `yaml:"user,omitempty"`
	AllowedUsers    []string `yaml:"allowed_users,omitempty"`
	KeyPath         string   `yaml:"key_path,omitempty"`
	UseAgent        bool     `yaml:"use_agent,omitempty"`
	UseKeyring      bool     `yaml:"use_keyring,omitempty"`
	UseVaultKey     bool     `yaml:"use_vault_key,omitempty"`
	KnownHosts      string   `yaml:"known_hosts,omitempty"`
	UseSystemSSH    bool     `yaml:"use_system_ssh,omitempty"`
	SSHAlias        string   `yaml:"ssh_alias,omitempty"`
	AllowedPaths    []string `yaml:"allowed_paths,omitempty"`
	AllowedServices []string `yaml:"allowed_services,omitempty"`

	useAgentSet        bool
	useKeyringSet      bool
	useVaultKeySet     bool
	keyPathSet         bool
	allowedServicesSet bool
}

type HostPatch struct {
	Hostname        *string
	Port            *int
	User            *string
	AllowedUsers    *[]string
	KeyPath         *string
	UseAgent        *bool
	UseKeyring      *bool
	UseVaultKey     *bool
	KnownHosts      *string
	UseSystemSSH    *bool
	SSHAlias        *string
	AllowedPaths    *[]string
	AllowedServices *[]string
}

// ResolvePath lookup order:
//  1. explicit (--config)
//  2. RLOG_CONFIG env var
//  3. OS user config directory (rlog/config.yaml)
func ResolvePath(explicit string) (string, error) {
	if explicit != "" {
		return expandHome(explicit), nil
	}
	if env := os.Getenv(EnvConfigPath); env != "" {
		return expandHome(env), nil
	}
	return userConfigPath()
}

func userConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", &ConfigError{Msg: "cannot determine user config directory", Err: err}
	}
	return filepath.Join(dir, "rlog", "config.yaml"), nil
}

func Load(cfgPath string) (*Config, error) {
	if cfgPath == "" {
		var err error
		cfgPath, err = ResolvePath("")
		if err != nil {
			return nil, err
		}
	}
	// #nosec G304 -- config path is explicitly supplied by the operator (--config / RLOG_CONFIG / UserConfigDir).
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &ConfigError{Msg: fmt.Sprintf("config not found at %s (run \"rlog add\" to add a server)", cfgPath)}
		}
		return nil, &ConfigError{Msg: fmt.Sprintf("cannot read %s", cfgPath), Err: err}
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, &ConfigError{Msg: "invalid YAML", Err: err}
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return nil, &ConfigError{Msg: "config YAML is empty"}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, &ConfigError{Msg: "expected YAML mapping at root of config"}
	}
	if err := validateKnownKeys(root, allowedRootKeys, "config", true, nil); err != nil {
		return nil, err
	}
	if defNode := findResolvedMapValue(root, "defaults"); defNode != nil && defNode.Kind != yaml.ScalarNode {
		if err := validateKnownKeys(defNode, allowedDefaultsKeys, "defaults", false, nil); err != nil {
			return nil, err
		}
	}
	if profsNode := findResolvedMapValue(root, "profiles"); profsNode != nil && profsNode.Kind != yaml.ScalarNode {
		if err := validateMapChildrenKnownKeys(profsNode, allowedProfileKeys, "profile"); err != nil {
			return nil, err
		}
	}
	if hostsNode := findResolvedMapValue(root, "hosts"); hostsNode != nil && hostsNode.Kind != yaml.ScalarNode {
		if err := validateMapChildrenKnownKeys(hostsNode, allowedHostKeys, "host"); err != nil {
			return nil, err
		}
	}

	var raw struct {
		Defaults            Defaults                 `yaml:"defaults"`
		RedactPatterns      []string                 `yaml:"redact_patterns"`
		ExtraRedactPatterns []string                 `yaml:"extra_redact_patterns"`
		Profiles            map[string]ProfileConfig `yaml:"profiles"`
		Hosts               map[string]yaml.Node     `yaml:"hosts"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, &ConfigError{Msg: "invalid YAML", Err: err}
	}

	cfg := Config{
		Defaults:             raw.Defaults,
		RedactPatterns:       raw.RedactPatterns,
		ExtraRedactPatterns:  raw.ExtraRedactPatterns,
		Profiles:             raw.Profiles,
		Hosts:                make(map[string]HostConfig, len(raw.Hosts)),
		customRedactPatterns: len(raw.RedactPatterns) > 0,
	}
	for name, node := range raw.Hosts {
		var h HostConfig
		if err := node.Decode(&h); err != nil {
			return nil, &ConfigError{Msg: fmt.Sprintf("invalid host %q", name), Err: err}
		}
		h.Alias = name
		h.useAgentSet = nodeHasKey(&node, "use_agent")
		h.useKeyringSet = nodeHasKey(&node, "use_keyring")
		h.useVaultKeySet = nodeHasKey(&node, "use_vault_key")
		h.keyPathSet = nodeHasKey(&node, "key_path")
		h.allowedServicesSet = nodeHasKey(&node, "allowed_services")
		cfg.Hosts[name] = h
	}

	if err := cfg.validateRawDefaults(); err != nil {
		return nil, err
	}
	if err := cfg.applyProfiles(); err != nil {
		return nil, err
	}
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func validateMapChildrenKnownKeys(m *yaml.Node, allowed map[string]bool, kind string) error {
	resolved := resolveAlias(m, nil)
	if resolved == nil || resolved.Kind != yaml.MappingNode {
		return nil
	}
	visited := make(map[*yaml.Node]bool)
	return walkMappingEntries(resolved, visited, func(k, v *yaml.Node) error {
		return validateKnownKeys(v, allowed, fmt.Sprintf("%s %q", kind, k.Value), false, nil)
	})
}

func validateKnownKeys(node *yaml.Node, allowed map[string]bool, scope string, allowXPrefix bool, visited map[*yaml.Node]bool) error {
	node = resolveAlias(node, visited)
	if node == nil || node.Kind == yaml.ScalarNode {
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return &ConfigError{Msg: fmt.Sprintf("expected YAML mapping for %s", scope)}
	}
	if visited == nil {
		visited = make(map[*yaml.Node]bool)
	}
	if visited[node] {
		return nil
	}
	visited[node] = true

	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valNode := node.Content[i+1]
		if keyNode.Value == "<<" {
			if err := walkMergeNode(valNode, visited, func(merged *yaml.Node) error {
				return validateKnownKeys(merged, allowed, scope, allowXPrefix, visited)
			}); err != nil {
				return err
			}
			continue
		}
		if allowXPrefix && strings.HasPrefix(keyNode.Value, "x-") {
			continue
		}
		if !allowed[keyNode.Value] {
			return &ConfigError{Msg: fmt.Sprintf("unknown key %q in %s", keyNode.Value, scope)}
		}
	}
	return nil
}

func resolveAlias(n *yaml.Node, visited map[*yaml.Node]bool) *yaml.Node {
	seen := 0
	for n != nil && n.Kind == yaml.AliasNode {
		if visited != nil && visited[n] {
			return nil
		}
		seen++
		if seen > 64 {
			return nil
		}
		n = n.Alias
	}
	return n
}

func walkMergeNode(val *yaml.Node, visited map[*yaml.Node]bool, fn func(*yaml.Node) error) error {
	switch val.Kind {
	case yaml.AliasNode:
		if target := resolveAlias(val, visited); target != nil {
			return fn(target)
		}
	case yaml.MappingNode:
		return fn(val)
	case yaml.SequenceNode:
		for _, item := range val.Content {
			if target := resolveAlias(item, visited); target != nil {
				if err := fn(target); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func walkMappingEntries(m *yaml.Node, visited map[*yaml.Node]bool, fn func(k, v *yaml.Node) error) error {
	m = resolveAlias(m, visited)
	if m == nil || m.Kind != yaml.MappingNode || visited[m] {
		return nil
	}
	visited[m] = true
	for i := 0; i+1 < len(m.Content); i += 2 {
		k := m.Content[i]
		v := m.Content[i+1]
		if k.Value == "<<" {
			if err := walkMergeNode(v, visited, func(merged *yaml.Node) error {
				return walkMappingEntries(merged, visited, fn)
			}); err != nil {
				return err
			}
			continue
		}
		if err := fn(k, v); err != nil {
			return err
		}
	}
	return nil
}

func findResolvedMapValue(m *yaml.Node, key string) *yaml.Node {
	return findResolvedMapValueVisited(m, key, make(map[*yaml.Node]bool))
}

func findResolvedMapValueVisited(m *yaml.Node, key string, visited map[*yaml.Node]bool) *yaml.Node {
	m = resolveAlias(m, visited)
	if m == nil || m.Kind != yaml.MappingNode || visited[m] {
		return nil
	}
	visited[m] = true
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return resolveAlias(m.Content[i+1], visited)
		}
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == "<<" {
			var found *yaml.Node
			_ = walkMergeNode(m.Content[i+1], visited, func(merged *yaml.Node) error {
				if found == nil {
					found = findResolvedMapValueVisited(merged, key, visited)
				}
				return nil
			})
			if found != nil {
				return found
			}
		}
	}
	return nil
}

func nodeHasKey(m *yaml.Node, key string) bool {
	return findResolvedMapValueVisited(m, key, make(map[*yaml.Node]bool)) != nil
}

func (c *Config) applyProfiles() error {
	for name, h := range c.Hosts {
		if h.Profile == "" {
			continue
		}
		prof, ok := c.Profiles[h.Profile]
		if !ok {
			return &ConfigError{Msg: fmt.Sprintf("host %q references unknown profile %q", name, h.Profile)}
		}
		if h.Hostname == "" && prof.Hostname != "" {
			h.Hostname = prof.Hostname
		}
		if h.Port == 0 && prof.Port != 0 {
			h.Port = prof.Port
		}
		if h.User == "" && prof.User != "" {
			h.User = prof.User
		}
		if len(h.AllowedUsers) == 0 && len(prof.AllowedUsers) > 0 {
			h.AllowedUsers = append([]string(nil), prof.AllowedUsers...)
		}
		if !h.keyPathSet && h.KeyPath == "" && prof.KeyPath != "" {
			h.KeyPath = prof.KeyPath
		}
		if !h.useAgentSet && prof.UseAgent != nil {
			h.UseAgent = *prof.UseAgent
		}
		if !h.useKeyringSet && prof.UseKeyring != nil {
			h.UseKeyring = *prof.UseKeyring
		}
		if !h.useVaultKeySet && prof.UseVaultKey != nil {
			h.UseVaultKey = *prof.UseVaultKey
		}
		if h.KnownHosts == "" && prof.KnownHosts != "" {
			h.KnownHosts = prof.KnownHosts
		}
		if len(h.AllowedPaths) == 0 && len(prof.AllowedPaths) > 0 {
			h.AllowedPaths = append([]string(nil), prof.AllowedPaths...)
		}
		if !h.allowedServicesSet && len(h.AllowedServices) == 0 && len(prof.AllowedServices) > 0 {
			h.AllowedServices = append([]string(nil), prof.AllowedServices...)
		}
		c.Hosts[name] = h
	}
	return nil
}

func (c *Config) validateRawDefaults() error {
	if c.Defaults.ConnectTimeout < 0 {
		return &ConfigError{Msg: "connect_timeout cannot be negative"}
	}
	if c.Defaults.CmdTimeout < 0 {
		return &ConfigError{Msg: "cmd_timeout cannot be negative"}
	}
	if c.Defaults.MaxLines < 0 {
		return &ConfigError{Msg: "max_lines cannot be negative"}
	}
	if c.Defaults.MaxBytes < 0 {
		return &ConfigError{Msg: "max_bytes cannot be negative"}
	}
	return nil
}

func (c *Config) applyDefaults() error {
	if c.Defaults.ConnectTimeout == 0 {
		c.Defaults.ConnectTimeout = DefaultConnectTimeout
	}
	if c.Defaults.CmdTimeout == 0 {
		c.Defaults.CmdTimeout = DefaultCmdTimeout
	}
	if c.Defaults.MaxLines == 0 {
		c.Defaults.MaxLines = DefaultMaxLines
	}
	if c.Defaults.MaxBytes == 0 {
		c.Defaults.MaxBytes = DefaultMaxBytes
	}
	if c.Defaults.RedactSecrets == nil {
		t := true
		c.Defaults.RedactSecrets = &t
	}
	if *c.Defaults.RedactSecrets && len(c.RedactPatterns) == 0 {
		c.RedactPatterns = append([]string(nil), DefaultRedactPatterns...)
	}
	if c.Defaults.AuditLog != "" {
		c.Defaults.AuditLog = expandHome(c.Defaults.AuditLog)
	}

	for name, h := range c.Hosts {
		h.Alias = name
		if h.Port == 0 {
			h.Port = DefaultPort
		}
		if h.KeyPath != "" {
			h.KeyPath = expandHome(h.KeyPath)
		}
		if !h.UseSystemSSH {
			if h.KnownHosts == "" {
				h.KnownHosts = expandHome("~/.ssh/known_hosts")
			} else {
				h.KnownHosts = expandHome(h.KnownHosts)
			}
		}
		if len(h.AllowedPaths) == 0 && len(c.Defaults.AllowedPaths) > 0 {
			h.AllowedPaths = append([]string(nil), c.Defaults.AllowedPaths...)
		}
		if len(h.AllowedPaths) > 0 {
			expanded := make([]string, len(h.AllowedPaths))
			for i, p := range h.AllowedPaths {
				if strings.Contains(p, "{user}") && h.User == "" && len(h.AllowedUsers) == 0 {
					return &ConfigError{Msg: fmt.Sprintf("host %q uses {user} in allowed_paths entry %q but has empty user", name, p)}
				}
				p = strings.ReplaceAll(p, "{host}", name)
				expanded[i] = p
			}
			h.AllowedPaths = expanded
		}
		c.Hosts[name] = h
	}
	return nil
}

func (c *Config) Validate() error {
	for name, h := range c.Hosts {
		if err := ValidateHostEntry(name, h); err != nil {
			return err
		}
	}
	return nil
}

func ValidateHostEntry(name string, h HostConfig) error {
	if strings.TrimSpace(name) == "" {
		return &ConfigError{Msg: "host alias cannot be empty"}
	}
	if err := checkControlChars(name); err != nil {
		return &ConfigError{Msg: "host alias contains invalid control character"}
	}
	if h.Port == 0 {
		h.Port = DefaultPort
	}
	if len(h.AllowedPaths) == 0 {
		return &ConfigError{Msg: fmt.Sprintf("host %q must specify at least one allowed_paths entry", name)}
	}
	for _, p := range h.AllowedPaths {
		if err := validateAllowedPath(name, p); err != nil {
			return err
		}
	}
	for _, s := range h.AllowedServices {
		if strings.TrimSpace(s) == "" {
			return &ConfigError{Msg: fmt.Sprintf("host %q has empty allowed_services entry", name)}
		}
		if err := checkControlChars(s); err != nil {
			return &ConfigError{Msg: fmt.Sprintf("host %q has allowed_services entry with control character", name)}
		}
		if strings.HasPrefix(s, "-") {
			return &ConfigError{Msg: fmt.Sprintf("host %q has allowed_services entry %q starting with '-'", name, s)}
		}
	}
	for _, u := range h.AllowedUsers {
		if err := validateUsername(u); err != nil {
			return &ConfigError{Msg: fmt.Sprintf("host %q has invalid allowed_users entry %q: %v", name, u, err)}
		}
	}
	if h.UseSystemSSH {
		if h.UseKeyring {
			return &ConfigError{Msg: fmt.Sprintf("host %q cannot set both use_system_ssh and use_keyring", name)}
		}
		if h.UseVaultKey {
			return &ConfigError{Msg: fmt.Sprintf("host %q cannot set both use_system_ssh and use_vault_key", name)}
		}
		if h.User != "" {
			if err := validateUsername(h.User); err != nil {
				return &ConfigError{Msg: fmt.Sprintf("host %q has invalid user %q: %v", name, h.User, err)}
			}
		}
		if strings.TrimSpace(h.SSHAlias) == "" {
			return &ConfigError{Msg: fmt.Sprintf("host %q has use_system_ssh=true but empty ssh_alias", name)}
		}
		if err := checkControlChars(h.SSHAlias); err != nil {
			return &ConfigError{Msg: fmt.Sprintf("host %q has ssh_alias with control character", name)}
		}
		if strings.HasPrefix(h.SSHAlias, "-") || strings.ContainsAny(h.SSHAlias, " \t") {
			return &ConfigError{Msg: fmt.Sprintf("host %q has invalid ssh_alias %q", name, h.SSHAlias)}
		}
	} else {
		if strings.TrimSpace(h.Hostname) == "" {
			return &ConfigError{Msg: fmt.Sprintf("host %q must specify hostname", name)}
		}
		if err := checkControlChars(h.Hostname); err != nil {
			return &ConfigError{Msg: fmt.Sprintf("host %q has hostname with control character", name)}
		}
		if err := validateUsername(h.User); err != nil {
			return &ConfigError{Msg: fmt.Sprintf("host %q has invalid user %q: %v", name, h.User, err)}
		}
		if h.KeyPath != "" {
			if err := checkControlChars(h.KeyPath); err != nil {
				return &ConfigError{Msg: fmt.Sprintf("host %q has key_path with control character", name)}
			}
		}
		if h.KnownHosts != "" {
			if err := checkControlChars(h.KnownHosts); err != nil {
				return &ConfigError{Msg: fmt.Sprintf("host %q has known_hosts with control character", name)}
			}
		}
		if h.Port < 1 || h.Port > 65535 {
			return &ConfigError{Msg: fmt.Sprintf("host %q has invalid port %d", name, h.Port)}
		}
	}
	return nil
}

func (h HostConfig) ExpandAllowedPaths(effectiveUser string) ([]string, error) {
	if len(h.AllowedPaths) == 0 {
		return nil, &ConfigError{Msg: fmt.Sprintf("host %q must specify at least one allowed_paths entry", h.Alias)}
	}
	out := make([]string, len(h.AllowedPaths))
	for i, p := range h.AllowedPaths {
		if strings.Contains(p, "{user}") {
			if effectiveUser == "" {
				return nil, &ConfigError{Msg: fmt.Sprintf("host %q uses {user} in allowed_paths entry %q but has empty user", h.Alias, p)}
			}
			p = strings.ReplaceAll(p, "{user}", effectiveUser)
		}
		if err := validateAllowedPath(h.Alias, p); err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

func validateAllowedPath(name, p string) error {
	if err := checkControlChars(p); err != nil {
		return &ConfigError{Msg: fmt.Sprintf("host %q has allowed_paths entry with control character", name)}
	}
	if !strings.HasPrefix(p, "/") {
		return &ConfigError{Msg: fmt.Sprintf("host %q has non-absolute allowed_paths entry %q", name, p)}
	}
	if strings.Contains(p, "*") {
		return &ConfigError{Msg: fmt.Sprintf("host %q has allowed_paths entry %q containing '*' (use directory prefixes like /var/log instead)", name, p)}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return &ConfigError{Msg: fmt.Sprintf("host %q has allowed_paths entry %q containing '..'", name, p)}
		}
	}
	if path.Clean(p) == "/" {
		return &ConfigError{Msg: fmt.Sprintf("host %q cannot set allowed_paths to root \"/\"", name)}
	}
	return nil
}

func LoadRawHost(cfgPath, alias string) (HostConfig, bool, error) {
	doc, err := loadYAMLDoc(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return HostConfig{}, false, nil
		}
		return HostConfig{}, false, err
	}
	hostsNode := findMapValue(doc.Content[0], "hosts")
	if hostsNode == nil || hostsNode.Kind != yaml.MappingNode {
		return HostConfig{}, false, nil
	}
	node := findMapValue(hostsNode, alias)
	if node == nil {
		return HostConfig{}, false, nil
	}
	var h HostConfig
	if err = node.Decode(&h); err != nil {
		return HostConfig{}, false, &ConfigError{Msg: fmt.Sprintf("invalid host %q", alias), Err: err}
	}
	h.Alias = alias
	h.useAgentSet = nodeHasKey(node, "use_agent")
	h.useKeyringSet = nodeHasKey(node, "use_keyring")
	h.useVaultKeySet = nodeHasKey(node, "use_vault_key")
	h.keyPathSet = nodeHasKey(node, "key_path")
	h.allowedServicesSet = nodeHasKey(node, "allowed_services")
	return h, true, nil
}

func FindCaseInsensitiveAlias(cfgPath, alias string) (string, bool, error) {
	doc, err := loadYAMLDoc(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	hostsNode := findMapValue(doc.Content[0], "hosts")
	if hostsNode == nil || hostsNode.Kind != yaml.MappingNode {
		return "", false, nil
	}
	for i := 0; i+1 < len(hostsNode.Content); i += 2 {
		existing := hostsNode.Content[i].Value
		if existing != alias && strings.EqualFold(existing, alias) {
			return existing, true, nil
		}
	}
	return "", false, nil
}

func HostExists(cfgPath, alias string) bool {
	doc, err := loadYAMLDoc(cfgPath)
	if err != nil {
		return false
	}
	hostsNode := findMapValue(doc.Content[0], "hosts")
	if hostsNode == nil || hostsNode.Kind != yaml.MappingNode {
		return false
	}
	return findMapValue(hostsNode, alias) != nil
}

func ValidatePatchHost(cfgPath, alias string, patch HostPatch) error {
	doc, err := buildPatchedDoc(cfgPath, alias, patch)
	if err != nil {
		return err
	}
	return validateEncodedDoc(doc)
}

func PatchHost(cfgPath, alias string, patch HostPatch) error {
	doc, err := buildPatchedDoc(cfgPath, alias, patch)
	if err != nil {
		return err
	}
	if err = validateEncodedDoc(doc); err != nil {
		return err
	}
	return writeYAMLDoc(cfgPath, doc)
}

func buildPatchedDoc(cfgPath, alias string, patch HostPatch) (*yaml.Node, error) {
	doc, err := loadOrSeedYAMLDoc(cfgPath)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	hostsNode := ensureMapKey(root, "hosts")
	existing := findMapValue(hostsNode, alias)
	var hostNode *yaml.Node
	if existing != nil {
		if existing.Kind == yaml.AliasNode {
			return nil, &ConfigError{Msg: fmt.Sprintf("host %q is a YAML alias; edit %s directly", alias, cfgPath)}
		}
		if existing.Kind != yaml.MappingNode {
			return nil, &ConfigError{Msg: fmt.Sprintf("host %q must be a YAML mapping", alias)}
		}
		existing.Style = 0
		hostNode = existing
	} else {
		hostNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMapValue(hostsNode, alias, hostNode)
	}
	applyHostPatch(hostNode, patch)
	return doc, nil
}

func applyHostPatch(hostNode *yaml.Node, patch HostPatch) {
	if patch.Hostname != nil {
		setMapValue(hostNode, "hostname", scalarNode("!!str", *patch.Hostname))
	}
	if patch.Port != nil {
		setMapValue(hostNode, "port", scalarNode("!!int", fmt.Sprintf("%d", *patch.Port)))
	}
	if patch.User != nil {
		setMapValue(hostNode, "user", scalarNode("!!str", *patch.User))
	}
	if patch.AllowedUsers != nil {
		setMapValue(hostNode, "allowed_users", stringSeqNode(*patch.AllowedUsers))
	}
	if patch.KeyPath != nil {
		setMapValue(hostNode, "key_path", scalarNode("!!str", *patch.KeyPath))
	}
	if patch.UseAgent != nil {
		setMapValue(hostNode, "use_agent", boolNode(*patch.UseAgent))
	}
	if patch.UseKeyring != nil {
		setMapValue(hostNode, "use_keyring", boolNode(*patch.UseKeyring))
	}
	if patch.UseVaultKey != nil {
		setMapValue(hostNode, "use_vault_key", boolNode(*patch.UseVaultKey))
	}
	if patch.KnownHosts != nil {
		setMapValue(hostNode, "known_hosts", scalarNode("!!str", *patch.KnownHosts))
	}
	if patch.UseSystemSSH != nil {
		setMapValue(hostNode, "use_system_ssh", boolNode(*patch.UseSystemSSH))
	}
	if patch.SSHAlias != nil {
		setMapValue(hostNode, "ssh_alias", scalarNode("!!str", *patch.SSHAlias))
	}
	if patch.AllowedPaths != nil {
		setMapValue(hostNode, "allowed_paths", stringSeqNode(*patch.AllowedPaths))
	}
	if patch.AllowedServices != nil {
		// Keep an explicit empty sequence so clearing services does not restore a profile's allowlist.
		setMapValue(hostNode, "allowed_services", stringSeqNode(*patch.AllowedServices))
	}
}

func scalarNode(tag, value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
}

func boolNode(v bool) *yaml.Node {
	if v {
		return scalarNode("!!bool", "true")
	}
	return scalarNode("!!bool", "false")
}

func stringSeqNode(items []string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, item := range items {
		seq.Content = append(seq.Content, scalarNode("!!str", item))
	}
	return seq
}

func encodeDoc(doc *yaml.Node) ([]byte, error) {
	var buf strings.Builder
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, &ConfigError{Msg: "cannot encode config YAML", Err: err}
	}
	if err := enc.Close(); err != nil {
		return nil, &ConfigError{Msg: "cannot finalize config YAML", Err: err}
	}
	return []byte(buf.String()), nil
}

func validateEncodedDoc(doc *yaml.Node) error {
	data, err := encodeDoc(doc)
	if err != nil {
		return err
	}
	if _, err = Parse(data); err != nil {
		return fmt.Errorf("resulting config.yaml would be invalid: %w", err)
	}
	return nil
}

func UpsertHost(cfgPath, alias string, host HostConfig) error {
	if err := ValidateHostEntry(alias, host); err != nil {
		return err
	}
	doc, err := loadOrSeedYAMLDoc(cfgPath)
	if err != nil {
		return err
	}
	root := doc.Content[0]
	hostsNode := ensureMapKey(root, "hosts")

	var hostNode yaml.Node
	if err = hostNode.Encode(host); err != nil {
		return &ConfigError{Msg: "cannot encode host entry", Err: err}
	}
	setMapValue(hostsNode, alias, &hostNode)

	if err = validateEncodedDoc(doc); err != nil {
		return err
	}
	return writeYAMLDoc(cfgPath, doc)
}

func ValidateRemoveHost(cfgPath, alias string) error {
	doc, _, err := buildRemovedDoc(cfgPath, alias)
	if err != nil {
		return err
	}
	return validateEncodedDoc(doc)
}

func RemoveHost(cfgPath, alias string) (HostConfig, error) {
	doc, removed, err := buildRemovedDoc(cfgPath, alias)
	if err != nil {
		return HostConfig{}, err
	}
	if err = validateEncodedDoc(doc); err != nil {
		return HostConfig{}, err
	}
	if err = writeYAMLDoc(cfgPath, doc); err != nil {
		return HostConfig{}, err
	}
	return removed, nil
}

func buildRemovedDoc(cfgPath, alias string) (*yaml.Node, HostConfig, error) {
	doc, err := loadYAMLDoc(cfgPath)
	if err != nil {
		return nil, HostConfig{}, err
	}
	hostsNode := findMapValue(doc.Content[0], "hosts")
	if hostsNode == nil || hostsNode.Kind != yaml.MappingNode {
		return nil, HostConfig{}, &ConfigError{Msg: fmt.Sprintf("host %q not found in %s", alias, cfgPath)}
	}
	idx := findMapKeyIndex(hostsNode, alias)
	if idx < 0 {
		return nil, HostConfig{}, &ConfigError{Msg: fmt.Sprintf("host %q not found in %s", alias, cfgPath)}
	}
	var removed HostConfig
	if err = hostsNode.Content[idx+1].Decode(&removed); err != nil {
		removed = HostConfig{Alias: alias}
	}
	removed.Alias = alias
	hostsNode.Content = append(hostsNode.Content[:idx], hostsNode.Content[idx+2:]...)
	return doc, removed, nil
}

func loadOrSeedYAMLDoc(cfgPath string) (*yaml.Node, error) {
	doc, err := loadYAMLDoc(cfgPath)
	if err == nil {
		return doc, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var seeded yaml.Node
	if err = yaml.Unmarshal([]byte(seedConfigYAML), &seeded); err != nil {
		return nil, &ConfigError{Msg: "cannot seed starter config", Err: err}
	}
	return &seeded, nil
}

func loadYAMLDoc(cfgPath string) (*yaml.Node, error) {
	// #nosec G304 -- operator-selected config path.
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err = yaml.Unmarshal(data, &doc); err != nil {
		return nil, &ConfigError{Msg: fmt.Sprintf("cannot parse existing %s", cfgPath), Err: err}
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		if err = yaml.Unmarshal([]byte(seedConfigYAML), &doc); err != nil {
			return nil, &ConfigError{Msg: "cannot seed empty config", Err: err}
		}
	}
	if doc.Content[0].Kind != yaml.MappingNode {
		return nil, &ConfigError{Msg: fmt.Sprintf("expected YAML mapping at root of %s", cfgPath)}
	}
	return &doc, nil
}

func resolveConfigWriteTarget(cfgPath string) (string, error) {
	fi, err := os.Lstat(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfgPath, nil
		}
		return "", &ConfigError{Msg: fmt.Sprintf("cannot stat %s", cfgPath), Err: err}
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return cfgPath, nil
	}
	resolved, evalErr := filepath.EvalSymlinks(cfgPath)
	if evalErr == nil {
		return resolved, nil
	}
	if !errors.Is(evalErr, os.ErrNotExist) {
		return "", &ConfigError{Msg: fmt.Sprintf("cannot resolve symlink %s", cfgPath), Err: evalErr}
	}
	linkTarget, readErr := os.Readlink(cfgPath)
	if readErr != nil {
		return "", &ConfigError{Msg: fmt.Sprintf("cannot read symlink %s", cfgPath), Err: readErr}
	}
	if !filepath.IsAbs(linkTarget) {
		linkTarget = filepath.Join(filepath.Dir(cfgPath), linkTarget)
	}
	return filepath.Clean(linkTarget), nil
}

func writeYAMLDoc(cfgPath string, doc *yaml.Node) error {
	data, err := encodeDoc(doc)
	if err != nil {
		return err
	}
	targetPath, err := resolveConfigWriteTarget(cfgPath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(targetPath)
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return &ConfigError{Msg: "cannot create config directory", Err: err}
	}
	tmp, err := os.CreateTemp(dir, ".rlog-config-*.tmp")
	if err != nil {
		return &ConfigError{Msg: fmt.Sprintf("cannot create temp file in %s", dir), Err: err}
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err = tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return &ConfigError{Msg: "cannot set config temp file permissions", Err: err}
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return &ConfigError{Msg: fmt.Sprintf("cannot write temp config %s", tmpPath), Err: err}
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return &ConfigError{Msg: fmt.Sprintf("cannot sync temp config %s", tmpPath), Err: err}
	}
	if err = tmp.Close(); err != nil {
		cleanup()
		return &ConfigError{Msg: fmt.Sprintf("cannot close temp config %s", tmpPath), Err: err}
	}
	if err = os.Rename(tmpPath, targetPath); err != nil {
		cleanup()
		return &ConfigError{Msg: fmt.Sprintf("cannot replace %s (another program may have it open); original file kept", targetPath), Err: err}
	}
	return nil
}

func findMapKeyIndex(m *yaml.Node, key string) int {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i
		}
	}
	return -1
}

func findMapValue(m *yaml.Node, key string) *yaml.Node {
	idx := findMapKeyIndex(m, key)
	if idx < 0 {
		return nil
	}
	return m.Content[idx+1]
}

func ensureMapKey(m *yaml.Node, key string) *yaml.Node {
	if existing := findMapValue(m, key); existing != nil && existing.Kind == yaml.MappingNode {
		existing.Style = 0
		return existing
	}
	val := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setMapValue(m, key, val)
	return val
}

func setMapValue(m *yaml.Node, key string, val *yaml.Node) {
	if idx := findMapKeyIndex(m, key); idx >= 0 {
		m.Content[idx+1] = val
		return
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		val,
	)
}

func validateUsername(u string) error {
	if strings.TrimSpace(u) == "" {
		return errors.New("cannot be empty")
	}
	if err := checkControlChars(u); err != nil {
		return err
	}
	if strings.HasPrefix(u, "-") || strings.ContainsAny(u, " \t") {
		return errors.New("must not start with '-' or contain whitespace")
	}
	return nil
}

func checkControlChars(s string) error {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0 || b == '\r' || b == '\n' || b < 0x20 || b == 0x7f {
			return errors.New("invalid control character")
		}
	}
	return nil
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}
