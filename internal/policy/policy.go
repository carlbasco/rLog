package policy

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"rlog/internal/config"
)

type PolicyError struct {
	Msg           string
	SymlinkEscape bool
}

func (e *PolicyError) Error() string {
	return fmt.Sprintf("policy error: %s", e.Msg)
}

func IsPolicyError(err error) bool {
	var pe *PolicyError
	return errors.As(err, &pe)
}

var validPriorities = map[string]string{
	"emerg":   "emerg",
	"alert":   "alert",
	"crit":    "crit",
	"err":     "err",
	"error":   "err",
	"warning": "warning",
	"warn":    "warning",
	"notice":  "notice",
	"info":    "info",
	"debug":   "debug",
	"0":       "0",
	"1":       "1",
	"2":       "2",
	"3":       "3",
	"4":       "4",
	"5":       "5",
	"6":       "6",
	"7":       "7",
}

func ValidateHost(cfg *config.Config, alias string) (config.HostConfig, error) {
	if err := rejectControlChars(alias, "host"); err != nil {
		return config.HostConfig{}, err
	}
	h, ok := cfg.Hosts[alias]
	if !ok {
		return config.HostConfig{}, &PolicyError{Msg: fmt.Sprintf("host %q is not in allowlist", alias)}
	}
	return h, nil
}

// Always uses POSIX path.Clean (not path/filepath) so Windows builds preserve "/".
func ValidatePath(hostCfg config.HostConfig, rawPath string) (string, error) {
	if strings.TrimSpace(rawPath) == "" {
		return "", &PolicyError{Msg: "path cannot be empty"}
	}
	if err := rejectControlChars(rawPath, "path"); err != nil {
		return "", err
	}
	if !strings.HasPrefix(rawPath, "/") {
		return "", &PolicyError{Msg: fmt.Sprintf("path %q must be absolute", rawPath)}
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			return "", &PolicyError{Msg: fmt.Sprintf("path %q must not contain '..'", rawPath)}
		}
	}

	cleaned := path.Clean(rawPath)
	for _, allowed := range hostCfg.AllowedPaths {
		base := path.Clean(allowed)
		if base == "/" {
			// Fail closed: root "/" must never grant unrestricted read access.
			continue
		}
		if cleaned == base || strings.HasPrefix(cleaned, base+"/") {
			return cleaned, nil
		}
	}
	return "", &PolicyError{Msg: fmt.Sprintf("path %q is outside allowed_paths", rawPath)}
}

func ValidateResolvedPath(hostCfg config.HostConfig, resolved string) (string, error) {
	trimmed := strings.TrimRight(resolved, "\r\n")
	if trimmed == "" {
		return "", &PolicyError{Msg: "resolved path is empty"}
	}
	if strings.ContainsAny(trimmed, "\r\n") {
		return "", &PolicyError{Msg: "resolved path contains unexpected newline"}
	}
	cleaned, err := ValidatePath(hostCfg, trimmed)
	if err != nil {
		return "", &PolicyError{Msg: "resolved symlink target is outside allowed_paths", SymlinkEscape: true}
	}
	return cleaned, nil
}

func ValidateService(hostCfg config.HostConfig, service string) (string, error) {
	if strings.TrimSpace(service) == "" {
		return "", &PolicyError{Msg: "service cannot be empty"}
	}
	if err := rejectControlChars(service, "service"); err != nil {
		return "", err
	}
	for _, allowed := range hostCfg.AllowedServices {
		if service == allowed {
			return service, nil
		}
	}
	return "", &PolicyError{Msg: fmt.Sprintf("service %q is not in allowed_services", service)}
}

func ValidateUser(hostCfg config.HostConfig, requested string) (string, error) {
	if requested == "" {
		return hostCfg.User, nil
	}
	if err := rejectControlChars(requested, "user"); err != nil {
		return "", err
	}
	if strings.HasPrefix(requested, "-") || strings.ContainsAny(requested, " \t") {
		return "", &PolicyError{Msg: fmt.Sprintf("invalid user %q", requested)}
	}
	if requested == hostCfg.User {
		return requested, nil
	}
	for _, allowed := range hostCfg.AllowedUsers {
		if requested == allowed {
			return requested, nil
		}
	}
	return "", &PolicyError{Msg: fmt.Sprintf("user %q is not in allowed_users", requested)}
}

func ValidateGlob(glob string) error {
	if glob == "" {
		return nil
	}
	if err := rejectControlChars(glob, "glob"); err != nil {
		return err
	}
	if strings.Contains(glob, "/") {
		return &PolicyError{Msg: "glob must match filenames only and must not contain '/'"}
	}
	if _, err := path.Match(glob, ""); err != nil {
		return &PolicyError{Msg: fmt.Sprintf("invalid glob pattern %q", glob)}
	}
	return nil
}

func ValidateSince(since string) error {
	if since == "" {
		return nil
	}
	return rejectControlChars(since, "since")
}

func ValidatePriority(priority string) error {
	_, err := NormalizePriority(priority)
	return err
}

func NormalizePriority(priority string) (string, error) {
	if priority == "" {
		return "", nil
	}
	if err := rejectControlChars(priority, "priority"); err != nil {
		return "", err
	}
	norm, ok := validPriorities[strings.ToLower(priority)]
	if !ok {
		return "", &PolicyError{Msg: fmt.Sprintf("invalid priority %q", priority)}
	}
	return norm, nil
}

func ValidatePattern(pattern string) error {
	if pattern == "" {
		return &PolicyError{Msg: "pattern cannot be empty"}
	}
	return rejectControlChars(pattern, "pattern")
}

func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func ClampInt(val, defaultVal, maxVal int) int {
	if val <= 0 {
		val = defaultVal
	}
	if maxVal > 0 && val > maxVal {
		return maxVal
	}
	return val
}

func rejectControlChars(s, field string) error {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b == 0 || b == '\r' || b == '\n' || b < 0x20 || b == 0x7f {
			return &PolicyError{Msg: fmt.Sprintf("%s contains invalid control character", field)}
		}
	}
	return nil
}
