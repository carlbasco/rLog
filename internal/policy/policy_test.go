package policy

import (
	"testing"

	"rlog/internal/config"
)

func testHost() config.HostConfig {
	return config.HostConfig{
		Hostname:        "10.0.0.1",
		Port:            22,
		User:            "logreader",
		AllowedPaths:    []string{"/var/log", "/srv/api/logs/"},
		AllowedServices: []string{"nginx.service", "api.service"},
	}
}

func TestValidateHost(t *testing.T) {
	cfg := &config.Config{
		Hosts: map[string]config.HostConfig{"prod": testHost()},
	}
	if _, err := ValidateHost(cfg, "prod"); err != nil {
		t.Fatalf("expected valid host, got %v", err)
	}
	if _, err := ValidateHost(cfg, "10.0.0.1"); !IsPolicyError(err) {
		t.Fatalf("expected policy error for raw IP, got %v", err)
	}
	if _, err := ValidateHost(cfg, "prod\nrm -rf /"); !IsPolicyError(err) {
		t.Fatalf("expected policy error for newline, got %v", err)
	}
}

func TestValidatePath(t *testing.T) {
	h := testHost()
	allowed := []struct {
		in   string
		want string
	}{
		{"/var/log", "/var/log"},
		{"/var/log/nginx/error.log", "/var/log/nginx/error.log"},
		{"/var/log//nginx/./error.log", "/var/log/nginx/error.log"},
		{"/srv/api/logs/app.log", "/srv/api/logs/app.log"},
	}
	for _, tc := range allowed {
		got, err := ValidatePath(h, tc.in)
		if err != nil {
			t.Errorf("ValidatePath(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidatePath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	denied := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"relative", "var/log/syslog"},
		{"traversal", "/var/log/../../etc/passwd"},
		{"dotdot normalized inside", "/var/log/nginx/../syslog"},
		{"prefix boundary bypass", "/var/log-evil/a.log"},
		{"outside", "/etc/shadow"},
		{"null byte", "/var/log/a\x00.log"},
		{"newline", "/var/log/a\n.log"},
		{"carriage return", "/var/log/a\r.log"},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := ValidatePath(h, tc.in); err == nil {
				t.Errorf("ValidatePath(%q) = %q, want error", tc.in, got)
			} else if !IsPolicyError(err) {
				t.Errorf("expected PolicyError, got %T: %v", err, err)
			}
		})
	}
}

func TestValidateResolvedPath(t *testing.T) {
	h := testHost()
	got, err := ValidateResolvedPath(h, "/var/log/nginx/error.log\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "/var/log/nginx/error.log" {
		t.Errorf("got %q, want /var/log/nginx/error.log", got)
	}
	if _, err := ValidateResolvedPath(h, "/etc/shadow\n"); !IsPolicyError(err) {
		t.Fatalf("expected symlink escape error, got %v", err)
	} else if got := err.Error(); got != "policy error: resolved symlink target is outside allowed_paths" {
		t.Errorf("symlink escape error leaked target path: %q", got)
	}
	if _, err := ValidateResolvedPath(h, "/var/log/a\n/etc/shadow"); !IsPolicyError(err) {
		t.Fatalf("expected multiline error, got %v", err)
	}
	// Fail closed even if a caller constructs HostConfig bypassing config.Validate.
	rootHost := config.HostConfig{AllowedPaths: []string{"/"}}
	if _, err := ValidatePath(rootHost, "/etc/shadow"); !IsPolicyError(err) {
		t.Fatalf("expected root allowed_paths to fail closed, got %v", err)
	}
}

func TestValidateService(t *testing.T) {
	h := testHost()
	if got, err := ValidateService(h, "nginx.service"); err != nil || got != "nginx.service" {
		t.Fatalf("expected nginx.service allowed, got %q, %v", got, err)
	}
	if _, err := ValidateService(h, "sshd.service"); !IsPolicyError(err) {
		t.Fatalf("expected policy error for disallowed service, got %v", err)
	}
}

func TestValidateUser(t *testing.T) {
	h := testHost()
	h.AllowedUsers = []string{"appuser"}

	if got, err := ValidateUser(h, ""); err != nil || got != "logreader" {
		t.Fatalf("empty user = (%q, %v), want (logreader, nil)", got, err)
	}
	if got, err := ValidateUser(h, "logreader"); err != nil || got != "logreader" {
		t.Fatalf("default user = (%q, %v), want (logreader, nil)", got, err)
	}
	if got, err := ValidateUser(h, "appuser"); err != nil || got != "appuser" {
		t.Fatalf("allowed user = (%q, %v), want (appuser, nil)", got, err)
	}
	if _, err := ValidateUser(h, "root"); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError for root, got %v", err)
	}
	if _, err := ValidateUser(h, "-root"); !IsPolicyError(err) {
		t.Fatalf("expected PolicyError for leading dash, got %v", err)
	}
}

func TestValidatePriorityAndGlob(t *testing.T) {
	if err := ValidatePriority("err"); err != nil {
		t.Errorf("unexpected error for err: %v", err)
	}
	if err := ValidatePriority("3"); err != nil {
		t.Errorf("unexpected error for 3: %v", err)
	}
	if err := ValidatePriority("bogus"); !IsPolicyError(err) {
		t.Errorf("expected error for bogus priority, got %v", err)
	}
	if err := ValidateGlob("*.log"); err != nil {
		t.Errorf("unexpected error for *.log: %v", err)
	}
	if err := ValidateGlob("../secret"); !IsPolicyError(err) {
		t.Errorf("expected error for glob with /, got %v", err)
	}
}

func TestShellQuote(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"/var/log/a.log", "'/var/log/a.log'"},
		{"a'b", `'a'\''b'`},
		{"; rm -rf / && $(id) `who`", "'; rm -rf / && $(id) `who`'"},
		{"-rf", "'-rf'"},
	}
	for _, tc := range cases {
		if got := ShellQuote(tc.in); got != tc.want {
			t.Errorf("ShellQuote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestClampInt(t *testing.T) {
	if got := ClampInt(0, 100, 200); got != 100 {
		t.Errorf("got %d, want 100", got)
	}
	if got := ClampInt(500, 100, 200); got != 200 {
		t.Errorf("got %d, want 200", got)
	}
	if got := ClampInt(42, 100, 200); got != 42 {
		t.Errorf("got %d, want 42", got)
	}
}
