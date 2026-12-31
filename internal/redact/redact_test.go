package redact_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"rlog/internal/config"
	"rlog/internal/redact"
)

func loadPatternsFromExampleConfig(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("read config.example.yaml: %v", err)
	}
	var block []string
	inBlock := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "# redact_patterns:" {
			inBlock = true
			block = append(block, "redact_patterns:")
			continue
		}
		if inBlock {
			if strings.HasPrefix(line, "#   -") {
				block = append(block, strings.TrimPrefix(line, "# "))
				continue
			}
			break
		}
	}
	var parsed struct {
		RedactPatterns []string `yaml:"redact_patterns"`
	}
	if err = yaml.Unmarshal([]byte(strings.Join(block, "\n")), &parsed); err != nil {
		t.Fatalf("parse commented redact_patterns from config.example.yaml: %v", err)
	}
	if len(parsed.RedactPatterns) != len(config.DefaultRedactPatterns) {
		t.Fatalf("config.example.yaml has %d patterns, DefaultRedactPatterns has %d", len(parsed.RedactPatterns), len(config.DefaultRedactPatterns))
	}
	return parsed.RedactPatterns
}

func TestRedactBuiltInAndExamplePatternsMatch(t *testing.T) {
	examplePatterns := loadPatternsFromExampleConfig(t)
	for i := range examplePatterns {
		if examplePatterns[i] != config.DefaultRedactPatterns[i] {
			t.Errorf("pattern %d drifted between config.example.yaml and DefaultRedactPatterns:\nexample: %s\ndefault: %s", i, examplePatterns[i], config.DefaultRedactPatterns[i])
		}
	}

	r, err := redact.New(true, examplePatterns)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	cases := []struct {
		name   string
		in     string
		want   string
		secret string
	}{
		{"bearer token", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def", "Authorization: Bearer [REDACTED]", "eyJhbGciOiJIUzI1NiJ9"},
		{"api key quoted", `api_key="sk_live_1234567890"`, "api_key=[REDACTED]", "sk_live_1234567890"},
		{"password plain", "password=supersecret", "password=[REDACTED]", "supersecret"},
		{"password with hash (RLOG-001)", "password=abc#SecretTail", "password=[REDACTED]", "SecretTail"},
		{"password with amp (RLOG-001)", "password=abc&SecretTail", "password=[REDACTED]", "SecretTail"},
		{"grep line prefix", "1:password=abc#SecretTail", "1:password=[REDACTED]", "SecretTail"},
		{"grep filename prefix", "app.log:1:password=abc&SecretTail", "app.log:1:password=[REDACTED]", "SecretTail"},
		{"grep filename and context prefix", "app.log:2-token=SecretToken", "app.log:2-token=[REDACTED]", "SecretToken"},
		{"grep unspaced password colon", "42:password:#SecretTail", "42:password:[REDACTED]", "SecretTail"},
		{"grep multiline field prefixes", "1:password=SecretOne\n2:token=SecretTwo\n", "1:password=[REDACTED]\n2:token=[REDACTED]\n", "Secret"},
		{"password starting with hash (RLOG-001)", "password=#secret", "password=[REDACTED]", "secret"},
		{"unspaced password colon with hash (RLOG-001)", "password:#secret", "password:[REDACTED]", "secret"},
		{"password:x", "password:mysecret", "password:[REDACTED]", "mysecret"},
		{"pwd=", "pwd=letmein", "pwd=[REDACTED]", "letmein"},
		{"passwd=", "passwd=oldpass", "passwd=[REDACTED]", "oldpass"},
		{"SECRET_KEY=", "SECRET_KEY=verysecretkey", "SECRET_KEY=[REDACTED]", "verysecretkey"},
		{"aws secret access key", "secret_access_key=abc123def", "secret_access_key=[REDACTED]", "abc123def"},
		{"authorization basic", "Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic [REDACTED]", "dXNlcjpwYXNz"},
		{"url userinfo password", "https://alice:hunter2@db.internal:5432/app", "https://alice:[REDACTED]db.internal:5432/app", "hunter2"},
		{"xml password tag", "<password>xmlsecret</password>", "<password>[REDACTED]</password>", "xmlsecret"},
		{"cli flag password space", "app --password cliSecret --port 80", "app --password [REDACTED] --port 80", "cliSecret"},
		{"cli flag token equals", "curl --token=tok123", "curl --token=[REDACTED]", "tok123"},
		{"nested json escaped", `{"payload":"{\"password\":\"inner\\\"secret\"}"}`, `{"payload":"{\"password\":\"[REDACTED]\"}"}`, "secret"},
		{"quoted password with spaces", `password="my secret pass"`, "password=[REDACTED]", "secret"},
		{"truncated quoted password at EOF", `password="my secret truncated`, "password=[REDACTED]", "truncated"},
		{"json token keeps key", `{"token":"abc123"}`, `{"token":[REDACTED]}`, "abc123"},
		{"yaml token keeps key", "token: supersecret", "token: [REDACTED]", "supersecret"},
		{"query param masks value only", "https://example.com/mcp-token-retriever?token=xyz123&page=2", "https://example.com/mcp-token-retriever?token=[REDACTED]&page=2", "xyz123"},
		{"compound query param preserves url", "https://example.com/api?access_token=xyz123&page=2#frag", "https://example.com/api?access_token=[REDACTED]&page=2#frag", "xyz123"},
		{"query param preserves url fragment", "https://example.com/api?token=xyz123#frag", "https://example.com/api?token=[REDACTED]#frag", "xyz123"},
		{"json escaped double quotes", `{"password": "abc\"def\"ghi"}`, `{"password": [REDACTED]}`, "ghi"},
		{"truncated escaped double quote", `{"password": "a\"secret`, `{"password": [REDACTED]`, "secret"},
		{"single-quoted escaped apostrophe", `password='it\'s secret'`, "password=[REDACTED]", "secret"},
		{"aws access key", "key=AKIAIOSFODNN7EXAMPLE", "key=[REDACTED]", "AKIAIOSFODNN7EXAMPLE"},
		{"pem key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "[REDACTED]", "MIIEowIBAAKCAQEA"},
		{"truncated pem key start", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA", "[REDACTED]", "MIIEowIBAAKCAQEA"},
		{"truncated pem key tail", "MIIEowIBAAKCAQEA\nABCDEF0123456789\n-----END RSA PRIVATE KEY-----", "[REDACTED]", "MIIEowIBAAKCAQEA"},
		{"unclosed quote does not hide next line", "password=\"abc\nINFO next line ok", "password=[REDACTED]\nINFO next line ok", "abc"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := r.Redact(tc.in)
			if !changed {
				t.Fatalf("expected redaction for %s", tc.name)
			}
			if strings.Contains(got, tc.secret) {
				t.Errorf("secret %q leaked in output: %q", tc.secret, got)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestRedactCleanAndURLInputs(t *testing.T) {
	r, err := redact.New(true, config.DefaultRedactPatterns)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	inputs := []string{
		"2026-12-30T08:00:00Z INFO GET /health 200 2ms",
		"https://example.com/mcp-token-retriever/health",
		"https://mcp-token:8080/health",
		"my-token:8080",
	}
	for _, in := range inputs {
		got, changed := r.Redact(in)
		if changed {
			t.Errorf("expected no redaction for %q, got %q", in, got)
		}
		if got != in {
			t.Errorf("got %q, want %q", got, in)
		}
	}
}

func TestRedactDisabled(t *testing.T) {
	r, err := redact.New(false, config.DefaultRedactPatterns)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	in := "password=supersecret"
	got, changed := r.Redact(in)
	if changed || got != in {
		t.Errorf("expected unchanged output when disabled, got %q (changed=%v)", got, changed)
	}
}

func TestRedactUnnamedGroupAndSourceError(t *testing.T) {
	r, err := redact.New(true, []string{`secret_(abc|def)`})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	got, changed := r.Redact("value=secret_abc")
	if !changed || got != "value=[REDACTED]" {
		t.Errorf("expected full redaction for unnamed capture group, got %q (changed=%v)", got, changed)
	}

	_, err = redact.NewWithSources(true, []redact.PatternSource{{Pattern: "[unclosed", Source: "extra_redact_patterns"}})
	if err == nil || !strings.Contains(err.Error(), "extra_redact_patterns") || !strings.Contains(err.Error(), "[unclosed") {
		t.Errorf("expected error naming list and pattern, got %v", err)
	}
}
