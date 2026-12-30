package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"rlog/internal/config"
	"rlog/internal/reader"
	"rlog/internal/redact"
	"rlog/internal/sshclient"
)

type stubRunner struct {
	err error
}

func (s *stubRunner) Run(_ context.Context, _ config.HostConfig, cmd string, _ int64) (sshclient.RunResult, error) {
	if s.err != nil {
		return sshclient.RunResult{}, s.err
	}
	if strings.HasPrefix(cmd, "realpath") {
		return sshclient.RunResult{Stdout: "/var/log/nginx/error.log\n"}, nil
	}
	return sshclient.RunResult{Stdout: "2026-12-30 ERROR disk full\n"}, nil
}

func newTestMCPReader(t *testing.T) *reader.Reader {
	t.Helper()
	tr := true
	cfg := &config.Config{
		Defaults: config.Defaults{
			ConnectTimeout: 5 * time.Second,
			CmdTimeout:     10 * time.Second,
			MaxLines:       100,
			MaxBytes:       4096,
			RedactSecrets:  &tr,
		},
		RedactPatterns: config.DefaultRedactPatterns,
		Hosts: map[string]config.HostConfig{
			"prod": {
				Hostname:     "10.0.1.10",
				Port:         22,
				User:         "logreader",
				AllowedPaths: []string{"/var/log/nginx"},
				AllowedUnits: []string{"nginx.service"},
			},
		},
	}
	red, err := redact.New(true, cfg.RedactPatterns)
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}
	return &reader.Reader{Cfg: cfg, Runner: &stubRunner{}, Redactor: red, Mode: "mcp"}
}

func TestMCPServerListAndCallTools(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	server := NewServer(newTestMCPReader(t))
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)

	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	defer serverSession.Close()

	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer clientSession.Close()

	// 1. Verify tools/list returns all 9 read-only tools.
	listRes, err := clientSession.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	wantTools := map[string]bool{
		"list_hosts":     false,
		"list_logs":      false,
		"tail_log":       false,
		"head_log":       false,
		"read_log":       false,
		"grep_log":       false,
		"read_journal":   false,
		"server_status":  false,
		"service_status": false,
	}
	for _, tool := range listRes.Tools {
		if _, ok := wantTools[tool.Name]; ok {
			wantTools[tool.Name] = true
		}
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("tool %q missing ReadOnlyHint=true", tool.Name)
		}
		if tool.Annotations == nil || tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint {
			t.Errorf("tool %q expected DestructiveHint=false", tool.Name)
		}
	}
	for name, seen := range wantTools {
		if !seen {
			t.Errorf("missing tool %q", name)
		}
	}

	// 2. Call tail_log successfully.
	callRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_log",
		Arguments: map[string]any{
			"host":  "prod",
			"path":  "/var/log/nginx/error.log",
			"lines": 10,
		},
	})
	if err != nil {
		t.Fatalf("CallTool tail_log: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("expected success, got isError=true: %+v", callRes.Content)
	}
	tc, ok := callRes.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", callRes.Content[0])
	}
	var rr reader.ReadResult
	if err = json.Unmarshal([]byte(tc.Text), &rr); err != nil {
		t.Fatalf("unmarshal ReadResult: %v", err)
	}
	if rr.Host != "prod" || !strings.Contains(rr.Content, "disk full") {
		t.Errorf("unexpected ReadResult: %+v", rr)
	}

	// 3. Policy violation returns isError: true.
	errRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "tail_log",
		Arguments: map[string]any{
			"host": "prod",
			"path": "/etc/passwd",
		},
	})
	if err != nil {
		t.Fatalf("CallTool policy violation returned protocol error: %v", err)
	}
	if !errRes.IsError {
		t.Fatalf("expected isError=true for disallowed path")
	}

	// 4. Non-policy SSH errors must not leak local paths or internal IPs.
	sanitized := toolError(&sshclient.ClientError{
		PublicMsg: "SSH connection failed",
		Err:       errors.New("dial tcp 10.0.1.99:22 /home/user/.ssh/id_ed25519"),
	})
	if !sanitized.IsError {
		t.Fatalf("expected isError=true")
	}
	st, ok := sanitized.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent")
	}
	if strings.Contains(st.Text, "10.0.1.99") || strings.Contains(st.Text, "id_ed25519") {
		t.Errorf("toolError leaked sensitive info: %q", st.Text)
	}

	// 5. Sanitized RemoteError (e.g. file not found) is surfaced for AI agents.
	remRes := toolError(&reader.RemoteError{Msg: "tail failed (exit 1): No such file or directory"})
	if !remRes.IsError {
		t.Fatalf("expected isError=true for RemoteError")
	}
	rt, ok := remRes.Content[0].(*mcp.TextContent)
	if !ok || !strings.Contains(rt.Text, "No such file or directory") {
		t.Errorf("expected RemoteError message to surface, got %+v", remRes.Content)
	}
}
