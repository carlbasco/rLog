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
)

const (
	DefaultConnectTimeout = 5 * time.Second
	DefaultCmdTimeout     = 15 * time.Second
	DefaultMaxLines       = 200
	DefaultMaxBytes       = 65536
	DefaultPort           = 22
	EnvConfigPath         = "RLOG_CONFIG"
)

var DefaultRedactPatterns = []string{
	`(?i)(?P<prefix>bearer\s+)[a-z0-9\-._~+/]+=*`,
	`(?i)(?P<prefix>(?:api[_-]?key|token|secret|password)(?:\s*=\s*|["']\s*:\s*|\s*:\s+))(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s"'&#]+|"(?:\\.|[^"\\])*$|'(?:\\.|[^'\\])*$)`,
	`AKIA[0-9A-Z]{16}`,
	`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`,
}

const seedConfigYAML = `# rLog configuration (no passwords or private keys stored here).
# Use "rlog add" to onboard servers automatically.

defaults:
  connect_timeout: 5s
  cmd_timeout: 15s
  max_lines: 200
  max_bytes: 65536
  redact_secrets: true

hosts: {}
`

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
	Defaults       Defaults                 `yaml:"defaults"`
	RedactPatterns []string                 `yaml:"redact_patterns,omitempty"`
	Profiles       map[string]ProfileConfig `yaml:"profiles,omitempty"`
	Hosts          map[string]HostConfig    `yaml:"hosts"`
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
	Hostname     string   `yaml:"hostname,omitempty"`
	Port         int      `yaml:"port,omitempty"`
	User         string   `yaml:"user,omitempty"`
	AllowedUsers []string `yaml:"allowed_users,omitempty"`
	KeyPath      string   `yaml:"key_path,omitempty"`
	UseAgent     *bool    `yaml:"use_agent,omitempty"`
	UseKeyring   *bool    `yaml:"use_keyring,omitempty"`
	UseVaultKey  *bool    `yaml:"use_vault_key,omitempty"`
	KnownHosts   string   `yaml:"known_hosts,omitempty"`
	AllowedPaths []string `yaml:"allowed_paths,omitempty"`
	AllowedUnits []string `yaml:"allowed_units,omitempty"`
}

type HostConfig struct {
	Alias        string   `yaml:"-"`
	DefaultUser  string   `yaml:"-"`
	Profile      string   `yaml:"profile,omitempty"`
	Hostname     string   `yaml:"hostname,omitempty"`
	Port         int      `yaml:"port,omitempty"`
	User         string   `yaml:"user,omitempty"`
	AllowedUsers []string `yaml:"allowed_users,omitempty"`
	KeyPath      string   `yaml:"key_path,omitempty"`
	UseAgent     bool     `yaml:"use_agent,omitempty"`
	UseKeyring   bool     `yaml:"use_keyring,omitempty"`
	UseVaultKey  bool     `yaml:"use_vault_key,omitempty"`
	KnownHosts   string   `yaml:"known_hosts,omitempty"`
	UseSystemSSH bool     `yaml:"use_system_ssh,omitempty"`
	SSHAlias     string   `yaml:"ssh_alias,omitempty"`
	AllowedPaths []string `yaml:"allowed_paths,omitempty"`
	AllowedUnits []string `yaml:"allowed_units,omitempty"`

	useAgentSet    bool
	useKeyringSet  bool
	useVaultKeySet bool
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
	var raw struct {
		Defaults       Defaults                 `yaml:"defaults"`
		RedactPatterns []string                 `yaml:"redact_patterns"`
		Profiles       map[string]ProfileConfig `yaml:"profiles"`
		Hosts          map[string]yaml.Node     `yaml:"hosts"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, &ConfigError{Msg: "invalid YAML", Err: err}
	}

	cfg := Config{
		Defaults:       raw.Defaults,
		RedactPatterns: raw.RedactPatterns,
		Profiles:       raw.Profiles,
		Hosts:          make(map[string]HostConfig, len(raw.Hosts)),
	}
	for name, node := range raw.Hosts {
		var h HostConfig
		if err := node.Decode(&h); err != nil {
			return nil, &ConfigError{Msg: fmt.Sprintf("invalid host %q", name), Err: err}
		}
		h.Alias = name
		if nodeHasKey(&node, "use_agent") {
			h.useAgentSet = true
		}
		if nodeHasKey(&node, "use_keyring") {
			h.useKeyringSet = true
		}
		if nodeHasKey(&node, "use_vault_key") {
			h.useVaultKeySet = true
		}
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

func nodeHasKey(m *yaml.Node, key string) bool {
	if m.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return true
		}
	}
	return false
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
		if h.KeyPath == "" && prof.KeyPath != "" {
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
		if len(h.AllowedUnits) == 0 && len(prof.AllowedUnits) > 0 {
			h.AllowedUnits = append([]string(nil), prof.AllowedUnits...)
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
	}
	for _, u := range h.AllowedUnits {
		if strings.TrimSpace(u) == "" {
			return &ConfigError{Msg: fmt.Sprintf("host %q has empty allowed_units entry", name)}
		}
		if err := checkControlChars(u); err != nil {
			return &ConfigError{Msg: fmt.Sprintf("host %q has allowed_units entry with control character", name)}
		}
		if strings.HasPrefix(u, "-") {
			return &ConfigError{Msg: fmt.Sprintf("host %q has allowed_units entry %q starting with '-'", name, u)}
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
	return h, true, nil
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

// UpsertHost edits cfgPath using yaml.Node AST so comments and untouched host
// entries (including explicit `use_agent: false` overrides) are preserved.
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

	return writeYAMLDoc(cfgPath, doc)
}

func RemoveHost(cfgPath, alias string) (HostConfig, error) {
	doc, err := loadYAMLDoc(cfgPath)
	if err != nil {
		return HostConfig{}, err
	}
	hostsNode := findMapValue(doc.Content[0], "hosts")
	if hostsNode == nil || hostsNode.Kind != yaml.MappingNode {
		return HostConfig{}, &ConfigError{Msg: fmt.Sprintf("host %q not found in %s", alias, cfgPath)}
	}
	idx := findMapKeyIndex(hostsNode, alias)
	if idx < 0 {
		return HostConfig{}, &ConfigError{Msg: fmt.Sprintf("host %q not found in %s", alias, cfgPath)}
	}
	var removed HostConfig
	if err = hostsNode.Content[idx+1].Decode(&removed); err != nil {
		removed = HostConfig{Alias: alias}
	}
	removed.Alias = alias
	hostsNode.Content = append(hostsNode.Content[:idx], hostsNode.Content[idx+2:]...)

	if err = writeYAMLDoc(cfgPath, doc); err != nil {
		return HostConfig{}, err
	}
	return removed, nil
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

func writeYAMLDoc(cfgPath string, doc *yaml.Node) error {
	var buf strings.Builder
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return &ConfigError{Msg: "cannot encode config YAML", Err: err}
	}
	if err := enc.Close(); err != nil {
		return &ConfigError{Msg: "cannot finalize config YAML", Err: err}
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		return &ConfigError{Msg: "cannot create config directory", Err: err}
	}
	if err := os.WriteFile(cfgPath, []byte(buf.String()), 0o600); err != nil {
		return &ConfigError{Msg: fmt.Sprintf("cannot write %s", cfgPath), Err: err}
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
