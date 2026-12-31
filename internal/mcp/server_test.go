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
	if strings.HasPrefix(cmd, "test -f") {
		return sshclient.RunResult{ExitCode: 0}, nil
	}
	return sshclient.RunResult{Stdout: "2026-12-30 ERROR disk full\n", Stderr: "\nrlog-exit:0\n"}, nil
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
				Hostname:        "10.0.1.10",
				Port:            22,
				User:            "logreader",
				AllowedPaths:    []string{"/var/log/nginx"},
				AllowedServices: []string{"nginx.service"},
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
		if tool.Name == "grep_log" && !strings.Contains(tool.Description, "non-recursive") {
			t.Errorf("grep_log description missing non-recursive note: %q", tool.Description)
		}
	}
	for name, seen := range wantTools {
		if !seen {
			t.Errorf("missing tool %q", name)
		}
	}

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

	sanitized := toolError(&sshclient.ClientError{
		PublicMsg: "SSH connection failed",
		Err:       errors.New("dial tcp 10.0.1.99:22 /home/user/.ssh/id_ed25519"),
	})
	st, ok := sanitized.Content[0].(*mcp.TextContent)
	if !ok || !sanitized.IsError || strings.Contains(st.Text, "10.0.1.99") || strings.Contains(st.Text, "id_ed25519") {
		t.Errorf("toolError leaked sensitive info: %+v", sanitized.Content)
	}

	timeoutRes := toolError(&sshclient.ClientError{
		PublicMsg: "timed out after 45s (cmd_timeout in config.yaml); try a narrower search",
		Err:       context.DeadlineExceeded,
	})
	tt, ok := timeoutRes.Content[0].(*mcp.TextContent)
	if !ok || !strings.Contains(tt.Text, "cmd_timeout") {
		t.Errorf("expected specific cmd_timeout message to surface before generic deadline error, got %+v", timeoutRes.Content)
	}

	remRes := toolError(&reader.RemoteError{Msg: "tail failed (exit 1): No such file or directory"})
	rt, ok := remRes.Content[0].(*mcp.TextContent)
	if !ok || !remRes.IsError || !strings.Contains(rt.Text, "No such file or directory") {
		t.Errorf("expected RemoteError message to surface, got %+v", remRes.Content)
	}
}
