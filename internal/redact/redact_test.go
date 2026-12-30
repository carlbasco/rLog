package redact

import (
	"strings"
	"testing"

	"rlog/internal/config"
)

func TestRedactBuiltInPatterns(t *testing.T) {
	r, err := New(true, config.DefaultRedactPatterns)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	cases := []struct {
		name   string
		in     string
		want   string
		secret string
	}{
		{
			name:   "bearer token keeps prefix",
			in:     "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def",
			want:   "Authorization: Bearer [REDACTED]",
			secret: "eyJhbGciOiJIUzI1NiJ9",
		},
		{
			name:   "api key keeps prefix",
			in:     `api_key="sk_live_1234567890"`,
			want:   "api_key=[REDACTED]",
			secret: "sk_live_1234567890",
		},
		{
			name:   "password keeps prefix",
			in:     "password=supersecret",
			want:   "password=[REDACTED]",
			secret: "supersecret",
		},
		{
			name:   "quoted password with spaces keeps prefix",
			in:     `password="my secret pass"`,
			want:   "password=[REDACTED]",
			secret: "secret",
		},
		{
			name:   "truncated quoted password at EOF",
			in:     `password="my secret truncated`,
			want:   "password=[REDACTED]",
			secret: "truncated",
		},
		{
			name:   "json token keeps key",
			in:     `{"token":"abc123"}`,
			want:   `{"token":[REDACTED]}`,
			secret: "abc123",
		},
		{
			name:   "yaml token keeps key",
			in:     "token: supersecret",
			want:   "token: [REDACTED]",
			secret: "supersecret",
		},
		{
			name:   "query param masks only secret value",
			in:     "https://example.com/mcp-token-retriever?token=xyz123&page=2",
			want:   "https://example.com/mcp-token-retriever?token=[REDACTED]&page=2",
			secret: "xyz123",
		},
		{
			name:   "query param preserves url fragment",
			in:     "https://example.com/api?token=xyz123#frag",
			want:   "https://example.com/api?token=[REDACTED]#frag",
			secret: "xyz123",
		},
		{
			name:   "json escaped double quotes fully redacted",
			in:     `{"password": "abc\"def\"ghi"}`,
			want:   `{"password": [REDACTED]}`,
			secret: "ghi",
		},
		{
			name:   "truncated escaped double quote at EOF",
			in:     `{"password": "a\"secret`,
			want:   `{"password": [REDACTED]`,
			secret: "secret",
		},
		{
			name:   "single-quoted escaped apostrophe fully redacted",
			in:     `password='it\'s secret'`,
			want:   `password=[REDACTED]`,
			secret: "secret",
		},
		{
			name:   "aws key",
			in:     "key=AKIAIOSFODNN7EXAMPLE",
			want:   "key=[REDACTED]",
			secret: "AKIAIOSFODNN7EXAMPLE",
		},
		{
			name:   "pem key",
			in:     "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
			want:   "[REDACTED]",
			secret: "MIIEowIBAAKCAQEA",
		},
		{
			name:   "truncated pem key at EOF",
			in:     "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA",
			want:   "[REDACTED]",
			secret: "MIIEowIBAAKCAQEA",
		},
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
	r, err := New(true, config.DefaultRedactPatterns)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	inputs := []string{
		"2026-12-30T08:00:00Z INFO GET /health 200 2ms",
		"https://example.com/mcp-token-retriever/health",
		"https://mcp-token:8080/health",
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
	r, err := New(false, config.DefaultRedactPatterns)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	in := "password=supersecret"
	got, changed := r.Redact(in)
	if changed || got != in {
		t.Errorf("expected unchanged output when disabled, got %q (changed=%v)", got, changed)
	}
}

func TestRedactUnnamedGroupDoesNotLeakSecret(t *testing.T) {
	r, err := New(true, []string{`secret_(abc|def)`})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	got, changed := r.Redact("value=secret_abc")
	if !changed || got != "value=[REDACTED]" {
		t.Errorf("expected full redaction for unnamed capture group, got %q (changed=%v)", got, changed)
	}
}
