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
	Defaults       Defaults              `yaml:"defaults"`
	RedactPatterns []string              `yaml:"redact_patterns"`
	Hosts          map[string]HostConfig `yaml:"hosts"`
}

type Defaults struct {
	ConnectTimeout time.Duration `yaml:"connect_timeout"`
	CmdTimeout     time.Duration `yaml:"cmd_timeout"`
	MaxLines       int           `yaml:"max_lines"`
	MaxBytes       int64         `yaml:"max_bytes"`
	RedactSecrets  *bool         `yaml:"redact_secrets"`
	AuditLog       string        `yaml:"audit_log"`
}

func (d Defaults) RedactEnabled() bool {
	if d.RedactSecrets == nil {
		return true
	}
	return *d.RedactSecrets
}

type HostConfig struct {
	Hostname     string   `yaml:"hostname"`
	Port         int      `yaml:"port"`
	User         string   `yaml:"user"`
	KeyPath      string   `yaml:"key_path"`
	UseAgent     bool     `yaml:"use_agent"`
	KnownHosts   string   `yaml:"known_hosts"`
	UseSystemSSH bool     `yaml:"use_system_ssh"`
	SSHAlias     string   `yaml:"ssh_alias"`
	AllowedPaths []string `yaml:"allowed_paths"`
	AllowedUnits []string `yaml:"allowed_units"`
}

func ResolvePath(explicit string) (string, error) {
	if explicit != "" {
		return expandHome(explicit), nil
	}
	if env := os.Getenv(EnvConfigPath); env != "" {
		return expandHome(env), nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", &ConfigError{Msg: "cannot determine user config directory", Err: err}
	}
	return filepath.Join(dir, "rlog", "config.yaml"), nil
}

func Load(path string) (*Config, error) {
	if path == "" {
		var err error
		path, err = ResolvePath("")
		if err != nil {
			return nil, err
		}
	}
	// #nosec G304 -- config path is explicitly supplied by the operator (--config / RLOG_CONFIG / UserConfigDir).
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, &ConfigError{Msg: fmt.Sprintf("cannot read %s", path), Err: err}
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, &ConfigError{Msg: "invalid YAML", Err: err}
	}
	if err := cfg.validateRawDefaults(); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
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

func (c *Config) applyDefaults() {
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
		c.Hosts[name] = h
	}
}

func (c *Config) Validate() error {
	if len(c.Hosts) == 0 {
		return &ConfigError{Msg: "at least one host must be configured"}
	}
	for name, h := range c.Hosts {
		if strings.TrimSpace(name) == "" {
			return &ConfigError{Msg: "host alias cannot be empty"}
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
		if h.UseSystemSSH {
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
			if strings.TrimSpace(h.User) == "" {
				return &ConfigError{Msg: fmt.Sprintf("host %q must specify user", name)}
			}
			if err := checkControlChars(h.User); err != nil {
				return &ConfigError{Msg: fmt.Sprintf("host %q has user with control character", name)}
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
