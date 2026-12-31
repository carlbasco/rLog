package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"rlog/internal/policy"
	"rlog/internal/reader"
	"rlog/internal/sshclient"
)

const serverName = "rlog"

var serverVersion = "dev"

func SetVersion(v string) {
	if v != "" {
		serverVersion = v
	}
}

type emptyInput struct{}

func readOnlyAnnotations(title string) *mcp.ToolAnnotations {
	f := false
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    true,
		DestructiveHint: &f,
		IdempotentHint:  true,
	}
}

func NewServer(r *reader.Reader) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{
		Name:    serverName,
		Version: serverVersion,
	}, nil)

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_hosts",
		Description: "List configured allowlisted SSH hosts, allowed_paths (with {user} filled in for the default user), and allowed_services.",
		Annotations: readOnlyAnnotations("List Hosts"),
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return jsonOK(r.Hosts()), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_logs",
		Description: "List files inside an allowlisted remote log directory newest-first with type, size, and timestamp (default 100 entries, max 1000).",
		Annotations: readOnlyAnnotations("List Logs"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.ListRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.List(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "tail_log",
		Description: "Read the last N lines of an allowlisted remote log file (.gz supported; capped at max_lines and max_bytes, keeping the newest end).",
		Annotations: readOnlyAnnotations("Tail Log"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.TailRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.Tail(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "head_log",
		Description: "Read the first N lines of an allowlisted remote log file (.gz supported; capped at max_lines and max_bytes).",
		Annotations: readOnlyAnnotations("Head Log"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.HeadRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.Head(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "read_log",
		Description: "Read a bounded 1-indexed line range from an allowlisted remote log file (.gz supported; capped at max_lines and max_bytes).",
		Annotations: readOnlyAnnotations("Read Log"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.ReadRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.Read(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "grep_log",
		Description: "Search an allowlisted remote log file or directory (non-recursive; .gz uses zgrep). Extended regex (\\d is not supported, use [0-9]). For text with symbols such as foo(bar), use fixed_strings. Limits: max_matches default 50 (max 500), max_files default 10 (max 50, newest first), context max 5.",
		Annotations: readOnlyAnnotations("Grep Log"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.GrepRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.Grep(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "read_journal",
		Description: "Read journalctl output for an allowlisted systemd service (capped at max_lines and max_bytes, keeping the newest end). Accepts error/warn priority aliases.",
		Annotations: readOnlyAnnotations("Read Journal"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.JournalRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.Journal(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "server_status",
		Description: "Read basic server health (uptime, local disk usage via df -h -l, and memory via free -h). Reports partial failures in notes.",
		Annotations: readOnlyAnnotations("Server Status"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.StatusRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.Status(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	mcp.AddTool(s, &mcp.Tool{
		Name:        "service_status",
		Description: "Read systemctl status (without pager or journal lines) for an allowlisted systemd service.",
		Annotations: readOnlyAnnotations("Service Status"),
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in reader.ServiceStatusRequest) (*mcp.CallToolResult, any, error) {
		res, err := r.ServiceStatus(ctx, in)
		if err != nil {
			return toolError(err), nil, nil
		}
		return jsonOK(res), nil, nil
	})

	return s
}

func RunStdio(ctx context.Context, r *reader.Reader) error {
	s := NewServer(r)
	return s.Run(ctx, &mcp.StdioTransport{})
}

func jsonOK(v any) *mcp.CallToolResult {
	data, err := json.Marshal(v)
	if err != nil {
		return toolError(fmt.Errorf("marshal response: %w", err))
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(data)}},
	}
}

// toolError returns a concise, sanitized MCP tool error (never leaking key paths,
// known_hosts paths, internal IPs, or stack traces).
func toolError(err error) *mcp.CallToolResult {
	var msg string
	if pub, ok := sshclient.PublicMessage(err); ok {
		msg = pub
	} else {
		switch {
		case policy.IsPolicyError(err), reader.IsRemoteError(err):
			msg = err.Error()
		case errors.Is(err, context.DeadlineExceeded):
			msg = "remote command timed out"
		default:
			msg = "remote operation failed"
		}
	}
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: msg}},
	}
}
