package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerWritesJSONL(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "audit.log")
	l := New(p)
	err := l.Log(Entry{
		Mode:       "cli",
		Host:       "prod-api",
		Op:         "tail",
		Target:     "/var/log/nginx/error.log",
		Bytes:      128,
		Truncated:  false,
		OK:         true,
		DurationMS: 42,
	})
	if err != nil {
		t.Fatalf("Log failed: %v", err)
	}

	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 line, got %d", len(lines))
	}
	var got Entry
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("unmarshal audit entry: %v", err)
	}
	if got.Host != "prod-api" || got.Op != "tail" || !got.OK || got.Time == "" {
		t.Errorf("unexpected audit entry: %+v", got)
	}
}

func TestLoggerDisabledNoOp(t *testing.T) {
	l := New("")
	if err := l.Log(Entry{Host: "prod", Op: "tail", OK: true}); err != nil {
		t.Fatalf("disabled logger returned error: %v", err)
	}
}
