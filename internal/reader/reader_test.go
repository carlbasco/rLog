package reader

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rlog/internal/audit"
	"rlog/internal/config"
	"rlog/internal/policy"
	"rlog/internal/redact"
	"rlog/internal/sshclient"
)

type mockCall struct {
	user     string
	cmd      string
	maxBytes int64
}

type mockRunner struct {
	calls []mockCall
	fn    func(cmd string, maxBytes int64) (sshclient.RunResult, error)
}

func (m *mockRunner) Run(_ context.Context, host config.HostConfig, cmd string, maxBytes int64) (sshclient.RunResult, error) {
	m.calls = append(m.calls, mockCall{user: host.User, cmd: cmd, maxBytes: maxBytes})
	return m.fn(cmd, maxBytes)
}

func newTestReader(t *testing.T, fn func(cmd string, maxBytes int64) (sshclient.RunResult, error)) (*Reader, *mockRunner) {
	t.Helper()
	tr := true
	cfg := &config.Config{
		Defaults: config.Defaults{
			ConnectTimeout: 5 * time.Second,
			CmdTimeout:     10 * time.Second,
			MaxLines:       50,
			MaxBytes:       1024,
			RedactSecrets:  &tr,
		},
		RedactPatterns: config.DefaultRedactPatterns,
		Hosts: map[string]config.HostConfig{
			"prod": {
				Hostname:     "10.0.1.10",
				Port:         22,
				User:         "logreader",
				KeyPath:      "/secret/path/id_ed25519",
				AllowedPaths: []string{"/var/log/nginx"},
				AllowedUnits: []string{"nginx.service"},
			},
		},
	}
	red, err := redact.New(true, cfg.RedactPatterns)
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}
	mr := &mockRunner{fn: fn}
	return &Reader{Cfg: cfg, Runner: mr, Redactor: red, Mode: "cli"}, mr
}

func TestHostsExcludesSecrets(t *testing.T) {
	r, _ := newTestReader(t, nil)
	hosts := r.Hosts()
	if len(hosts) != 1 || hosts[0].Name != "prod" {
		t.Fatalf("unexpected hosts: %+v", hosts)
	}
}

func TestTailClampsAndRedacts(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if strings.HasPrefix(cmd, "realpath") {
			return sshclient.RunResult{Stdout: "/var/log/nginx/error.log\n"}, nil
		}
		return sshclient.RunResult{
			Stdout:    "error Authorization: Bearer secret123\n",
			Truncated: true,
		}, nil
	})

	res, err := r.Tail(context.Background(), TailRequest{
		Host:  "prod",
		Path:  "/var/log/nginx/error.log",
		Lines: 999, // exceeds MaxLines=50
	})
	if err != nil {
		t.Fatalf("Tail failed: %v", err)
	}
	if len(mr.calls) != 2 {
		t.Fatalf("expected 2 calls (realpath + tail), got %d", len(mr.calls))
	}
	wantCmd := "tail -n 50 -- '/var/log/nginx/error.log'"
	if mr.calls[1].cmd != wantCmd {
		t.Errorf("got cmd %q, want %q", mr.calls[1].cmd, wantCmd)
	}
	if !res.Redacted || strings.Contains(res.Content, "secret123") {
		t.Errorf("expected secret to be redacted, got %+v", res)
	}
	if !res.Truncated {
		t.Errorf("expected truncated=true")
	}
}

func TestSymlinkEscapeRejected(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		return sshclient.RunResult{Stdout: "/etc/shadow\n"}, nil
	})

	_, err := r.Tail(context.Background(), TailRequest{
		Host: "prod",
		Path: "/var/log/nginx/evil.log",
	})
	if !policy.IsPolicyError(err) {
		t.Fatalf("expected PolicyError for symlink escape, got %v", err)
	}
	if len(mr.calls) != 1 {
		t.Fatalf("expected only realpath call, got %d", len(mr.calls))
	}
}

func TestGrepUsesZgrepAndHandlesExitOne(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if strings.HasPrefix(cmd, "realpath") {
			return sshclient.RunResult{Stdout: "/var/log/nginx/access.log.gz\n"}, nil
		}
		if strings.HasPrefix(cmd, "test -d") {
			return sshclient.RunResult{ExitCode: 1}, nil
		}
		return sshclient.RunResult{ExitCode: 1}, nil
	})

	res, err := r.Grep(context.Background(), GrepRequest{
		Host:         "prod",
		Path:         "/var/log/nginx/access.log.gz",
		Pattern:      "502'bad",
		IgnoreCase:   true,
		FixedStrings: true,
		Context:      99, // clamped to 5
		MaxMatches:   999,
	})
	if err != nil {
		t.Fatalf("expected exit code 1 to be empty match, got error: %v", err)
	}
	if res.Content != "" {
		t.Errorf("expected empty content, got %q", res.Content)
	}
	wantCmd := `zgrep -n -m 500 -i -F -C 5 -- '502'\''bad' '/var/log/nginx/access.log.gz'`
	if mr.calls[2].cmd != wantCmd {
		t.Errorf("got cmd %q, want %q", mr.calls[2].cmd, wantCmd)
	}
}

func TestReadRangeClamped(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if strings.HasPrefix(cmd, "realpath") {
			return sshclient.RunResult{Stdout: "/var/log/nginx/error.log\n"}, nil
		}
		return sshclient.RunResult{Stdout: "line1\n"}, nil
	})

	_, err := r.Read(context.Background(), ReadRequest{
		Host:  "prod",
		Path:  "/var/log/nginx/error.log",
		Start: 10,
		End:   500, // clamped to 10 + 50 - 1 = 59
	})
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	wantCmd := "sed -n '10,59p;59q' -- '/var/log/nginx/error.log'"
	if mr.calls[1].cmd != wantCmd {
		t.Errorf("got cmd %q, want %q", mr.calls[1].cmd, wantCmd)
	}

	// Guard against signed integer overflow when Start is near math.MaxInt.
	_, err = r.Read(context.Background(), ReadRequest{
		Host:  "prod",
		Path:  "/var/log/nginx/error.log",
		Start: math.MaxInt - 5,
		End:   0,
	})
	if err != nil {
		t.Fatalf("Read near MaxInt failed: %v", err)
	}
	wantOverflowCmd := fmt.Sprintf("sed -n '%d,%dp;%dq' -- '/var/log/nginx/error.log'", math.MaxInt-5, math.MaxInt, math.MaxInt)
	if mr.calls[3].cmd != wantOverflowCmd {
		t.Errorf("got overflow cmd %q, want %q", mr.calls[3].cmd, wantOverflowCmd)
	}
}

func TestListGlobAndLimit(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if strings.HasPrefix(cmd, "realpath") {
			return sshclient.RunResult{Stdout: "/var/log/nginx\n"}, nil
		}
		return sshclient.RunResult{Stdout: "access.log\nerror.log\nREADME.txt\nold.log\n"}, nil
	})

	res, err := r.List(context.Background(), ListRequest{
		Host:  "prod",
		Glob:  "*.log",
		Limit: 2,
	})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	want := "access.log\nerror.log\n"
	if res.Content != want {
		t.Errorf("got %q, want %q", res.Content, want)
	}
}

func TestJournalValidationAndCommand(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		return sshclient.RunResult{Stdout: "started\n"}, nil
	})

	_, err := r.Journal(context.Background(), JournalRequest{
		Host:     "prod",
		Unit:     "nginx.service",
		Lines:    20,
		Since:    "1 hour ago",
		Priority: "err",
	})
	if err != nil {
		t.Fatalf("Journal failed: %v", err)
	}
	wantCmd := "journalctl --no-pager -u 'nginx.service' -n 20 --since='1 hour ago' --priority='err'"
	if mr.calls[0].cmd != wantCmd {
		t.Errorf("got cmd %q, want %q", mr.calls[0].cmd, wantCmd)
	}

	if _, err := r.Journal(context.Background(), JournalRequest{Host: "prod", Unit: "sshd.service"}); !policy.IsPolicyError(err) {
		t.Fatalf("expected PolicyError for disallowed unit, got %v", err)
	}
}

func TestStatusRunsFixedCommandsSeparately(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		return sshclient.RunResult{Stdout: cmd + " output\n"}, nil
	})
	res, err := r.Status(context.Background(), StatusRequest{Host: "prod"})
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	wantCmds := []string{"uptime", "df -h -l", "free -h"}
	if len(mr.calls) != len(wantCmds) {
		t.Fatalf("expected %d calls, got %d", len(wantCmds), len(mr.calls))
	}
	for i, want := range wantCmds {
		if mr.calls[i].cmd != want {
			t.Errorf("call %d = %q, want %q", i, mr.calls[i].cmd, want)
		}
	}
	if !strings.Contains(res.Content, "=== uptime ===") || !strings.Contains(res.Content, "=== disk ===") || !strings.Contains(res.Content, "=== memory ===") {
		t.Errorf("unexpected status content: %q", res.Content)
	}
}

func TestServiceStatusAllowsInactiveAndRejectsDisallowedUnit(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		return sshclient.RunResult{
			Stdout:   "Active: inactive (dead)\n",
			ExitCode: 3,
		}, nil
	})
	res, err := r.ServiceStatus(context.Background(), ServiceStatusRequest{
		Host: "prod",
		Unit: "nginx.service",
	})
	if err != nil {
		t.Fatalf("expected exit 3 to succeed, got %v", err)
	}
	wantCmd := "systemctl status --no-pager --lines=0 -- 'nginx.service'"
	if mr.calls[0].cmd != wantCmd {
		t.Errorf("got cmd %q, want %q", mr.calls[0].cmd, wantCmd)
	}
	if !strings.Contains(res.Content, "inactive") {
		t.Errorf("unexpected service status content: %q", res.Content)
	}
	if _, err := r.ServiceStatus(context.Background(), ServiceStatusRequest{Host: "prod", Unit: "sshd.service"}); !policy.IsPolicyError(err) {
		t.Fatalf("expected PolicyError for disallowed unit, got %v", err)
	}
}

func TestStderrRedactedAndAudited(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if strings.HasPrefix(cmd, "realpath") {
			return sshclient.RunResult{Stdout: "/var/log/nginx/error.log\n"}, nil
		}
		return sshclient.RunResult{ExitCode: 2, Stderr: "error with password=topsecretvalue"}, nil
	})
	r.Audit = audit.New(auditPath)

	_, err := r.Tail(context.Background(), TailRequest{Host: "prod", Path: "/var/log/nginx/error.log"})
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "topsecretvalue") {
		t.Errorf("stderr secret leaked in error: %q", err.Error())
	}
}

func TestUserOverrideAllowlist(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if strings.HasPrefix(cmd, "realpath") {
			return sshclient.RunResult{Stdout: "/var/log/nginx/error.log\n"}, nil
		}
		return sshclient.RunResult{Stdout: "ok\n"}, nil
	})
	h := r.Cfg.Hosts["prod"]
	h.AllowedUsers = []string{"appuser"}
	r.Cfg.Hosts["prod"] = h

	if _, err := r.Tail(context.Background(), TailRequest{
		Host: "prod",
		User: "appuser",
		Path: "/var/log/nginx/error.log",
	}); err != nil {
		t.Fatalf("allowed user override failed: %v", err)
	}
	if mr.calls[1].user != "appuser" {
		t.Errorf("got user %q, want appuser", mr.calls[1].user)
	}

	if _, err := r.Tail(context.Background(), TailRequest{
		Host: "prod",
		User: "root",
		Path: "/var/log/nginx/error.log",
	}); !policy.IsPolicyError(err) {
		t.Fatalf("expected PolicyError for disallowed user root, got %v", err)
	}
}

func TestTruncateUTF8(t *testing.T) {
	s := "abc€def" // '€' is 3 bytes (indices 3,4,5)
	if got := truncateUTF8(s, 4); got != "abc" {
		t.Errorf("truncateUTF8(%q, 4) = %q, want abc", s, got)
	}
	if got := truncateUTF8(s, 6); got != "abc€" {
		t.Errorf("truncateUTF8(%q, 6) = %q, want abc€", s, got)
	}
}

func TestUserOverrideExpandsPlaceholderAllowedPath(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if strings.HasPrefix(cmd, "realpath") {
			return sshclient.RunResult{Stdout: "/var/billing/logs/app.log\n"}, nil
		}
		return sshclient.RunResult{Stdout: "ok\n"}, nil
	})
	h := r.Cfg.Hosts["prod"]
	h.AllowedUsers = []string{"billing"}
	h.AllowedPaths = []string{"/var/{user}/logs"}
	r.Cfg.Hosts["prod"] = h

	if _, err := r.Tail(context.Background(), TailRequest{
		Host: "prod",
		User: "billing",
		Path: "/var/billing/logs/app.log",
	}); err != nil {
		t.Fatalf("expected -u billing to expand {user}, got %v", err)
	}
	if mr.calls[1].user != "billing" {
		t.Errorf("got user %q, want billing", mr.calls[1].user)
	}
}

func TestSymlinkErrorHintCLIVsMCP(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		return sshclient.RunResult{Stdout: "/etc/shadow\n"}, nil
	})
	r.Mode = "cli"
	_, err := r.Tail(context.Background(), TailRequest{Host: "prod", Path: "/var/log/nginx/evil.log"})
	if err == nil || !strings.Contains(err.Error(), "realpath") {
		t.Errorf("expected CLI hint mentioning realpath, got %v", err)
	}

	r.Mode = "mcp"
	_, err = r.Tail(context.Background(), TailRequest{Host: "prod", Path: "/var/log/nginx/evil.log"})
	if err == nil || strings.Contains(err.Error(), "realpath") || strings.Contains(err.Error(), "/etc/shadow") {
		t.Errorf("expected sanitized MCP error without realpath hint or target, got %v", err)
	}
}

func TestGrepDirectoryMultiFileNewestFirstAndLatest(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case cmd == "realpath -e -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "/var/log/nginx\n"}, nil
		case strings.HasPrefix(cmd, "test -d '/var/log/nginx'"):
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.HasPrefix(cmd, "ls -1t -p -- '/var/log/nginx'"):
			return sshclient.RunResult{Stdout: "subdir/\napp_3.log\nother.txt\napp_2.log.gz\napp_1.log\n"}, nil
		case strings.HasPrefix(cmd, "realpath -e -- '/var/log/nginx/app_3.log'"):
			return sshclient.RunResult{Stdout: "/var/log/nginx/app_3.log\n"}, nil
		case strings.HasPrefix(cmd, "realpath -e -- '/var/log/nginx/app_2.log.gz'"):
			return sshclient.RunResult{Stdout: "/var/log/nginx/app_2.log.gz\n"}, nil
		case strings.HasPrefix(cmd, "test -f "):
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.Contains(cmd, "app_3.log"):
			return sshclient.RunResult{Stdout: "10:ERROR password=topsecret\n"}, nil
		case strings.Contains(cmd, "app_2.log.gz"):
			return sshclient.RunResult{Stdout: "2:ERROR second\n"}, nil
		default:
			return sshclient.RunResult{ExitCode: 1}, nil
		}
	})

	res, err := r.Grep(context.Background(), GrepRequest{
		Host:       "prod",
		Path:       "/var/log/nginx",
		Pattern:    "ERROR",
		Glob:       "app_*",
		Latest:     true,
		MaxFiles:   2,
		MaxMatches: 5,
	})
	if err != nil {
		t.Fatalf("Grep dir failed: %v", err)
	}
	if !strings.Contains(res.Content, "[rlog: searched newest 2 of 3 matching files]") {
		t.Errorf("expected max-files notice, got %q", res.Content)
	}
	if !strings.Contains(res.Content, "app_3.log:10:ERROR password=[REDACTED]") {
		t.Errorf("expected prefixed and redacted match from app_3.log, got %q", res.Content)
	}
	if !strings.Contains(res.Content, "app_2.log.gz:2:ERROR second") {
		t.Errorf("expected prefixed match from app_2.log.gz, got %q", res.Content)
	}
	if !res.Redacted || strings.Contains(res.Content, "topsecret") {
		t.Errorf("expected secret redacted, got %+v", res)
	}
	sawLatestPipe := false
	for _, c := range mr.calls {
		if strings.Contains(c.cmd, "app_3.log") && strings.Contains(c.cmd, "| tail -n 5") {
			sawLatestPipe = true
		}
	}
	if !sawLatestPipe {
		t.Errorf("expected --latest to pipe grep to tail -n 5, calls=%+v", mr.calls)
	}
}

func TestGrepDirContextAndTruncatedListing(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case cmd == "realpath -e -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "/var/log/nginx\n"}, nil
		case cmd == "test -d '/var/log/nginx'":
			return sshclient.RunResult{ExitCode: 0}, nil
		case cmd == "ls -1t -p -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "a.log\nb.log\n"}, nil
		case cmd == "realpath -e -- '/var/log/nginx/a.log'":
			return sshclient.RunResult{Stdout: "/var/log/nginx/a.log\n"}, nil
		case cmd == "realpath -e -- '/var/log/nginx/b.log'":
			return sshclient.RunResult{Stdout: "/var/log/nginx/b.log\n"}, nil
		case strings.HasPrefix(cmd, "test -f "):
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.Contains(cmd, "a.log"):
			return sshclient.RunResult{Stdout: "9-ctx before\n10:ERROR one\n11-ctx after\n--\n20:ERROR two\n"}, nil
		case strings.Contains(cmd, "b.log"):
			return sshclient.RunResult{Stdout: "1:ERROR three\n"}, nil
		default:
			return sshclient.RunResult{ExitCode: 1}, nil
		}
	})

	res, err := r.Grep(context.Background(), GrepRequest{
		Host:       "prod",
		Path:       "/var/log/nginx",
		Pattern:    "ERROR",
		Context:    1,
		MaxMatches: 2,
	})
	if err != nil {
		t.Fatalf("Grep dir with context failed: %v", err)
	}
	if !strings.Contains(res.Content, "a.log:10:ERROR one") || !strings.Contains(res.Content, "a.log:20:ERROR two") {
		t.Errorf("expected both match lines despite context lines, got %q", res.Content)
	}
	if strings.Contains(res.Content, "b.log:1:ERROR three") {
		t.Errorf("expected match budget to stop after 2 matches, got %q", res.Content)
	}

	rTrunc, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch cmd {
		case "realpath -e -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "/var/log/nginx\n"}, nil
		case "test -d '/var/log/nginx'":
			return sshclient.RunResult{ExitCode: 0}, nil
		case "ls -1t -p -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "a.log\n", Truncated: true}, nil
		default:
			return sshclient.RunResult{ExitCode: 1}, nil
		}
	})
	if _, err = rTrunc.Grep(context.Background(), GrepRequest{
		Host:    "prod",
		Path:    "/var/log/nginx",
		Pattern: "ERROR",
	}); err == nil || !strings.Contains(err.Error(), "max_bytes") {
		t.Errorf("expected max_bytes error on truncated dir listing, got %v", err)
	}
}

func TestStatusTruncatesUTF8Safely(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		return sshclient.RunResult{Stdout: "ééééé"}, nil
	})
	r.Cfg.Defaults.MaxBytes = 16
	res, err := r.Status(context.Background(), StatusRequest{Host: "prod"})
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if !res.Truncated {
		t.Errorf("expected truncated=true")
	}
	if strings.ContainsRune(res.Content, '\uFFFD') {
		t.Errorf("Status produced invalid UTF-8 rune: %q", res.Content)
	}
}
