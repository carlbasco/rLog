package reader

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"rlog/internal/audit"
	"rlog/internal/config"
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

type localShellRunner struct{}

func (l *localShellRunner) Run(ctx context.Context, _ config.HostConfig, cmd string, maxBytes int64) (sshclient.RunResult, error) {
	c := exec.CommandContext(ctx, "/bin/sh", "-c", cmd)
	var outBuf, errBuf strings.Builder
	c.Stdout = &outBuf
	c.Stderr = &errBuf
	err := c.Run()
	code := 0
	if err != nil {
		if ctx.Err() != nil {
			return sshclient.RunResult{}, &sshclient.ClientError{PublicMsg: "timed out", Err: ctx.Err()}
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			return sshclient.RunResult{}, err
		}
	}
	out := outBuf.String()
	trunc := false
	if maxBytes > 0 && int64(len(out)) > maxBytes {
		out = out[:maxBytes]
		trunc = true
	}
	return sshclient.RunResult{Stdout: out, Stderr: errBuf.String(), ExitCode: code, Truncated: trunc, Bytes: len(out)}, nil
}

func newTestReader(t *testing.T, fn func(cmd string, maxBytes int64) (sshclient.RunResult, error)) (*Reader, *mockRunner) {
	t.Helper()
	tr := true
	cfg := &config.Config{
		Defaults: config.Defaults{
			ConnectTimeout: 10 * time.Second,
			CmdTimeout:     45 * time.Second,
			MaxLines:       50,
			MaxBytes:       1024,
			RedactSecrets:  &tr,
		},
		RedactPatterns: config.DefaultRedactPatterns,
		Hosts: map[string]config.HostConfig{
			"prod": {
				Hostname:        "10.0.1.10",
				Port:            22,
				User:            "logreader",
				KeyPath:         "/secret/path/id_ed25519",
				AllowedPaths:    []string{"/var/log/nginx"},
				AllowedServices: []string{"nginx.service"},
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

func TestHostsExpandsUserPlaceholderWithNote(t *testing.T) {
	r, _ := newTestReader(t, nil)
	h := r.Cfg.Hosts["prod"]
	h.AllowedPaths = []string{"/var/{user}/logs"}
	h.AllowedUsers = []string{"billing"}
	r.Cfg.Hosts["prod"] = h

	hosts := r.Hosts()
	if len(hosts) != 1 || hosts[0].AllowedPaths[0] != "/var/logreader/logs" {
		t.Fatalf("expected {user} expanded with default user, got %+v", hosts)
	}
	if !strings.Contains(hosts[0].Note, "allowed_paths") {
		t.Errorf("expected note about allowed_users override, got %q", hosts[0].Note)
	}
}

func TestTailClampsAndRedactsAndReportsNote(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case strings.HasPrefix(cmd, "realpath"):
			return sshclient.RunResult{Stdout: "/var/log/nginx/error.log\n"}, nil
		case strings.HasPrefix(cmd, "test -f"):
			return sshclient.RunResult{ExitCode: 0}, nil
		default:
			return sshclient.RunResult{
				Stdout: "error Authorization: Bearer secret123\n",
				Stderr: "setlocale: warning\n\nrlog-exit:0\n",
			}, nil
		}
	})

	res, err := r.Tail(context.Background(), TailRequest{
		Host:  "prod",
		Path:  "/var/log/nginx/error.log",
		Lines: 999,
	})
	if err != nil {
		t.Fatalf("Tail failed: %v", err)
	}
	if !strings.Contains(mr.calls[2].cmd, "tail -n 50 -- '/var/log/nginx/error.log'") || !strings.Contains(mr.calls[2].cmd, "tail -c 1025") {
		t.Errorf("unexpected wrapped tail cmd: %q", mr.calls[2].cmd)
	}
	if !res.Redacted || strings.Contains(res.Content, "secret123") {
		t.Errorf("expected secret redacted, got %+v", res)
	}
	if !res.Truncated || len(res.Notes) == 0 || !strings.Contains(res.Notes[0], "reduced to max_lines") {
		t.Errorf("expected truncated=true and clamping note, got %+v", res)
	}
}

func TestGrepUsesExtendedRegexAndTextMode(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case strings.HasPrefix(cmd, "realpath"):
			return sshclient.RunResult{Stdout: "/var/log/nginx/access.log.gz\n"}, nil
		case strings.HasPrefix(cmd, "test -d"):
			return sshclient.RunResult{ExitCode: 1}, nil
		case strings.HasPrefix(cmd, "test -f"):
			return sshclient.RunResult{ExitCode: 0}, nil
		default:
			return sshclient.RunResult{Stderr: "\nrlog-exit:1\n"}, nil
		}
	})

	res, err := r.Grep(context.Background(), GrepRequest{
		Host:    "prod",
		Path:    "/var/log/nginx/access.log.gz",
		Pattern: "ERROR|FATAL",
	})
	if err != nil || res.Content != "" {
		t.Fatalf("expected exit 1 empty match, got (%+v, %v)", res, err)
	}
	if !strings.Contains(mr.calls[3].cmd, "zgrep -n -a -E -m 51 -- 'ERROR|FATAL'") {
		t.Errorf("expected zgrep -n -a -E -m 51, got %q", mr.calls[3].cmd)
	}
}

func TestGrepRedactionAndSeparatedMatchLimit(t *testing.T) {
	cases := []struct {
		name       string
		output     string
		want       string
		context    int
		maxMatches int
		truncated  bool
	}{
		{
			name:   "secrets at start of matching lines",
			output: "1:password=abc#SecretTail\n2:token=SecretToken\n3:pwd:PrivateValue\n",
			want:   "1:password=[REDACTED]\n2:token=[REDACTED]\n3:pwd:[REDACTED]\n",
		},
		{
			name:       "separated context groups report omitted matches",
			output:     "1-before\n2:ERROR first\n3-after\n--\n8-before\n9:ERROR second\n10-after\n",
			want:       "1-before\n2:ERROR first\n3-after\n",
			context:    1,
			maxMatches: 1,
			truncated:  true,
		},
	}
	for _, directory := range []bool{false, true} {
		mode := "file"
		if directory {
			mode = "directory"
		}
		for _, tc := range cases {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				const dir = "/var/log/nginx"
				const file = dir + "/app.log"
				r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
					switch {
					case cmd == "realpath -e -- '"+dir+"'":
						return sshclient.RunResult{Stdout: dir + "\n"}, nil
					case cmd == "realpath -e -- '"+file+"'":
						return sshclient.RunResult{Stdout: file + "\n"}, nil
					case strings.HasPrefix(cmd, "test -d "):
						if directory {
							return sshclient.RunResult{}, nil
						}
						return sshclient.RunResult{ExitCode: 1}, nil
					case strings.HasPrefix(cmd, "test -f "):
						return sshclient.RunResult{}, nil
					case strings.HasPrefix(cmd, "find "):
						return sshclient.RunResult{Stdout: "100\tf\t100\tapp.log\x00"}, nil
					case strings.Contains(cmd, "grep -n "):
						return sshclient.RunResult{Stdout: tc.output, Stderr: "\nrlog-exit:0\n"}, nil
					default:
						t.Fatalf("unexpected remote command: %s", cmd)
						return sshclient.RunResult{}, nil
					}
				})
				target := file
				want := tc.want
				if directory {
					target = dir
					want = "app.log:" + strings.ReplaceAll(strings.TrimSuffix(want, "\n"), "\n", "\napp.log:") + "\n"
				}
				res, err := r.Grep(context.Background(), GrepRequest{
					Host: "prod", Path: target, Pattern: "password|token|pwd|ERROR",
					Context: tc.context, MaxMatches: tc.maxMatches,
				})
				if err != nil {
					t.Fatalf("Grep: %v", err)
				}
				if res.Content != want {
					t.Errorf("content = %q, want %q", res.Content, want)
				}
				if res.Truncated != tc.truncated {
					t.Errorf("truncated = %t, want %t", res.Truncated, tc.truncated)
				}
				if tc.truncated && !strings.Contains(strings.Join(res.Notes, " | "), "match limit reached") {
					t.Errorf("missing match-limit note: %v", res.Notes)
				}
				if !tc.truncated && !res.Redacted {
					t.Error("expected secrets to be marked as redacted")
				}
			})
		}
	}
}

func TestTrimGrepFirstReportsAdditionalMatches(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    string
		context int
		hit     bool
	}{
		{name: "single match with context", input: "1-before\n2:ERROR\n3-after\n", want: "1-before\n2:ERROR\n3-after\n", context: 1},
		{name: "separated groups", input: "1-before\n2:ERROR\n3-after\n--\n8-before\n9:ERROR\n10-after\n", want: "1-before\n2:ERROR\n3-after\n", context: 1, hit: true},
		{name: "overlapping context", input: "1:ERROR\n2-between\n3-between\n4:ERROR\n5-after\n", want: "1:ERROR\n2-between\n", context: 1, hit: true},
		{name: "adjacent matches", input: "1:ERROR\n2:ERROR\n", want: "1:ERROR\n", hit: true},
		{name: "exact match count", input: "1:ERROR\n", want: "1:ERROR\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, hit := trimGrepFirst(tc.input, 1, tc.context)
			if got != tc.want || hit != tc.hit {
				t.Fatalf("trimGrepFirst = (%q, %t), want (%q, %t)", got, hit, tc.want, tc.hit)
			}
		})
	}
}

func TestGrepExit124ReturnsHardTimeoutError(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case strings.HasPrefix(cmd, "realpath"):
			return sshclient.RunResult{Stdout: "/var/log/nginx/app.log\n"}, nil
		case strings.HasPrefix(cmd, "test -d"):
			return sshclient.RunResult{ExitCode: 1}, nil
		case strings.HasPrefix(cmd, "test -f"):
			return sshclient.RunResult{ExitCode: 0}, nil
		default:
			return sshclient.RunResult{Stdout: "1:ERROR partial\n", Stderr: "\nrlog-exit:124\n"}, nil
		}
	})
	_, err := r.Grep(context.Background(), GrepRequest{Host: "prod", Path: "/var/log/nginx/app.log", Pattern: "ERROR"})
	if err == nil || !strings.Contains(err.Error(), "cmd_timeout") {
		t.Fatalf("expected hard cmd_timeout error on exit 124 even with partial stdout, got %v", err)
	}
}

func TestJournalSinceAndPriorityNormalization(t *testing.T) {
	r, mr := newTestReader(t, func(_ string, _ int64) (sshclient.RunResult, error) {
		return sshclient.RunResult{Stdout: "line1\nline2\nline3\n", Stderr: "\nrlog-exit:0\n"}, nil
	})
	res, err := r.Journal(context.Background(), JournalRequest{
		Host:     "prod",
		Service:  "nginx.service",
		Lines:    2,
		Since:    "1 hour ago",
		Priority: "WARN",
	})
	if err != nil {
		t.Fatalf("Journal failed: %v", err)
	}
	cmd := mr.calls[0].cmd
	if strings.Contains(cmd, "'nginx.service' -n") || !strings.Contains(cmd, "--priority='warning'") || !strings.Contains(cmd, "tail -n 3") {
		t.Errorf("unexpected journal command: %q", cmd)
	}
	if !res.Truncated || res.Content != "line2\nline3\n" {
		t.Errorf("expected newest 2 lines and truncated=true, got %+v", res)
	}
}

func TestRealShellGrepTailReadAndList(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh + GNU coreutils test")
	}
	dir := t.TempDir()
	logA := filepath.Join(dir, "app_a.log")
	logB := filepath.Join(dir, "app_b.log")
	unreadable := filepath.Join(dir, "secret.log")
	gzLog := filepath.Join(dir, "old.log.gz")
	badGz := filepath.Join(dir, "bad.log.gz")

	contentA := "line1\nERROR first\nctx after 1\nline4\nline5\nline6\nERROR second\x00withnul\nctx after 2\nFATAL last\nctx after 3\n"
	if err := os.WriteFile(logA, []byte(contentA), 0o600); err != nil {
		t.Fatalf("write logA: %v", err)
	}
	if err := os.WriteFile(logB, []byte("ok line\nERROR in b\n"), 0o600); err != nil {
		t.Fatalf("write logB: %v", err)
	}
	if err := os.WriteFile(unreadable, []byte("ERROR hidden\n"), 0o000); err != nil {
		t.Fatalf("write unreadable: %v", err)
	}
	_ = os.WriteFile(badGz, []byte("not a gzip file"), 0o600)

	var gzFile *os.File
	gzFile, err := os.Create(gzLog)
	if err != nil {
		t.Fatalf("create gz: %v", err)
	}
	zw := gzip.NewWriter(gzFile)
	_, _ = zw.Write([]byte("head line\nERROR from gz\n"))
	_ = zw.Close()
	_ = gzFile.Close()

	// Create symlink pointing to logA (should be deduplicated in grepDir).
	if err = os.Symlink(logA, filepath.Join(dir, "current.log")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// Ensure logA is newer than logB.
	now := time.Now()
	_ = os.Chtimes(logB, now.Add(-1*time.Minute), now.Add(-1*time.Minute))
	_ = os.Chtimes(logA, now, now)

	tr := true
	cfg := &config.Config{
		Defaults: config.Defaults{
			ConnectTimeout: 5 * time.Second,
			CmdTimeout:     10 * time.Second,
			MaxLines:       50,
			MaxBytes:       4096,
			RedactSecrets:  &tr,
		},
		RedactPatterns: config.DefaultRedactPatterns,
		Hosts: map[string]config.HostConfig{
			"local": {Hostname: "127.0.0.1", Port: 22, User: "u", AllowedPaths: []string{dir}},
		},
	}
	red, _ := redact.New(true, cfg.RedactPatterns)
	r := &Reader{Cfg: cfg, Runner: &localShellRunner{}, Redactor: red, Mode: "cli"}

	// 1. A|B + NUL byte
	res, err := r.Grep(context.Background(), GrepRequest{Host: "local", Path: logA, Pattern: "ERROR|FATAL"})
	if err != nil {
		t.Fatalf("Grep A|B failed: %v", err)
	}
	if !strings.Contains(res.Content, "ERROR second") || !strings.Contains(res.Content, "FATAL last") {
		t.Errorf("expected extended regex + NUL byte matches, got %q", res.Content)
	}

	// 2. --latest with -C 1 keeps match AND context (RLOG-005)
	res, err = r.Grep(context.Background(), GrepRequest{Host: "local", Path: logA, Pattern: "FATAL", Latest: true, Context: 1, MaxMatches: 1})
	if err != nil {
		t.Fatalf("Grep --latest -C 1 failed: %v", err)
	}
	if !strings.Contains(res.Content, "FATAL last") || !strings.Contains(res.Content, "ctx after 3") {
		t.Errorf("expected FATAL last + trailing context, got %q", res.Content)
	}

	// 3. Directory search keeps trailing context after final allowed match (RLOG-006)
	res, err = r.Grep(context.Background(), GrepRequest{Host: "local", Path: dir, Pattern: "ERROR", Glob: "app_a.log", Context: 1, MaxMatches: 1})
	if err != nil {
		t.Fatalf("Grep dir trailing context failed: %v", err)
	}
	if !strings.Contains(res.Content, "ctx after 1") {
		t.Errorf("expected trailing context after final match, got %q", res.Content)
	}

	// 4. Read .gz and past EOF
	res, err = r.Tail(context.Background(), TailRequest{Host: "local", Path: gzLog, Lines: 5})
	if err != nil || !strings.Contains(res.Content, "ERROR from gz") {
		t.Errorf("Tail .gz = (%+v, %v)", res, err)
	}
	res, err = r.Read(context.Background(), ReadRequest{Host: "local", Path: logB, Start: 999})
	if err != nil || len(res.Notes) == 0 || !strings.Contains(res.Notes[0], "past end of file") {
		t.Errorf("expected past EOF note, got (%+v, %v)", res, err)
	}

	// 5. Unsupported compression rejected
	if _, err = r.Grep(context.Background(), GrepRequest{Host: "local", Path: filepath.Join(dir, "x.bz2"), Pattern: "a"}); err == nil {
		t.Errorf("expected error for .bz2")
	}

	// 6. List returns newest first with metadata
	res, err = r.List(context.Background(), ListRequest{Host: "local", Dir: dir, Glob: "app_*.log"})
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if !strings.Contains(res.Content, "app_a.log") || strings.Index(res.Content, "app_a.log") > strings.Index(res.Content, "app_b.log") {
		t.Errorf("expected app_a.log before app_b.log, got %q", res.Content)
	}

	// 7. Audit includes user & redacted pattern
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	r.Audit = audit.New(auditPath)
	_, _ = r.Grep(context.Background(), GrepRequest{Host: "local", Path: logB, Pattern: "password=supersecret"})
	auditBytes, _ := os.ReadFile(auditPath)
	if strings.Contains(string(auditBytes), "supersecret") || !strings.Contains(string(auditBytes), `"user":"u"`) {
		t.Errorf("unexpected audit entry: %s", auditBytes)
	}
}

func TestGrepDirPropagatesTransportError(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case cmd == "realpath -e -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "/var/log/nginx\n"}, nil
		case cmd == "test -d '/var/log/nginx'":
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.HasPrefix(cmd, "find "):
			return sshclient.RunResult{Stdout: "100\tf\t10\ta.log\x00"}, nil
		case cmd == "realpath -e -- '/var/log/nginx/a.log'":
			return sshclient.RunResult{}, &sshclient.ClientError{PublicMsg: "SSH connection failed", Err: errors.New("broken pipe")}
		default:
			return sshclient.RunResult{ExitCode: 1}, nil
		}
	})
	if _, err := r.Grep(context.Background(), GrepRequest{Host: "prod", Path: "/var/log/nginx", Pattern: "ERROR"}); err == nil {
		t.Fatalf("expected grepDir to propagate transport error instead of returning empty success (RLOG-007)")
	}
}

func TestReadRangeClampedAndMaxInt(t *testing.T) {
	r, mr := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case strings.HasPrefix(cmd, "realpath"):
			return sshclient.RunResult{Stdout: "/var/log/nginx/error.log\n"}, nil
		case strings.HasPrefix(cmd, "test -f"):
			return sshclient.RunResult{ExitCode: 0}, nil
		default:
			return sshclient.RunResult{Stdout: "line1\n", Stderr: "\nrlog-exit:0\n"}, nil
		}
	})

	_, err := r.Read(context.Background(), ReadRequest{
		Host: "prod", Path: "/var/log/nginx/error.log", Start: math.MaxInt - 5, End: 0,
	})
	if err != nil {
		t.Fatalf("Read near MaxInt failed: %v", err)
	}
	want := fmt.Sprintf("sed -n '%d,%dp;%dq' -- '/var/log/nginx/error.log'", math.MaxInt-5, math.MaxInt, math.MaxInt)
	if !strings.Contains(mr.calls[2].cmd, want) {
		t.Errorf("got %q, want substring %q", mr.calls[2].cmd, want)
	}
}

func TestStatusPartialFailureReturnsWorkingChecks(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		if cmd == "df -h -l" {
			return sshclient.RunResult{ExitCode: 1, Stderr: "permission denied"}, nil
		}
		return sshclient.RunResult{Stdout: cmd + " ok\n"}, nil
	})
	res, err := r.Status(context.Background(), StatusRequest{Host: "prod"})
	if err != nil {
		t.Fatalf("expected partial status to succeed, got %v", err)
	}
	if !strings.Contains(res.Content, "uptime") || !strings.Contains(res.Content, "free -h") || len(res.Notes) == 0 {
		t.Errorf("expected uptime+memory and failure note, got %+v", res)
	}
}

func TestSymlinkErrorHintCLIVsMCP(t *testing.T) {
	r, _ := newTestReader(t, func(_ string, _ int64) (sshclient.RunResult, error) {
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
		t.Errorf("expected sanitized MCP error, got %v", err)
	}
}

func TestTruncateAndTailUTF8(t *testing.T) {
	s := "abc€def"
	if got := truncateUTF8(s, 4); got != "abc" {
		t.Errorf("truncateUTF8(%q, 4) = %q, want abc", s, got)
	}
	if got := tailUTF8(s, 4); got != "def" {
		t.Errorf("tailUTF8(%q, 4) = %q, want def", s, got)
	}
}

func TestFormatSizeHugeFileNoPanic(t *testing.T) {
	if got := formatSize(1 << 55); got == "" {
		t.Errorf("expected non-empty size string")
	}
}

func TestSingleLineOverflowKeepsTail(t *testing.T) {
	longLine := strings.Repeat("A", 120) + "ENDMARKER\n"
	out, note := trimStartToMaxBytes(longLine, 50)
	if !strings.Contains(out, "ENDMARKER") || !strings.Contains(note, "single line exceeded max_bytes") {
		t.Errorf("trimStartToMaxBytes got (%q, %q)", out, note)
	}
	kept, hit := trimGrepLatest(out, 5, 0, true)
	if !hit || !strings.Contains(kept, "ENDMARKER") {
		t.Errorf("trimGrepLatest dropped single overlong match line: (%q, %v)", kept, hit)
	}
}

func TestParseExitSentinelWithTrailingStderr(t *testing.T) {
	stderr := "some warning\n\nrlog-exit:1\ntail: trailing pipe notice\n"
	code, clean, found := parseExitSentinel(stderr)
	if !found || code != 1 || strings.Contains(clean, "rlog-exit:") {
		t.Errorf("parseExitSentinel = (%d, %q, %v)", code, clean, found)
	}
}

func TestGrepDirPreservesFileNotesAndMatchLimitTruncation(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case cmd == "realpath -e -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "/var/log/nginx\n"}, nil
		case cmd == "test -d '/var/log/nginx'":
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.HasPrefix(cmd, "find "):
			return sshclient.RunResult{Stdout: "200\tf\t10\ta.log\x00100\tf\t10\tb.log\x00"}, nil
		case cmd == "realpath -e -- '/var/log/nginx/a.log'":
			return sshclient.RunResult{Stdout: "/var/log/nginx/a.log\n"}, nil
		case cmd == "realpath -e -- '/var/log/nginx/b.log'":
			return sshclient.RunResult{Stdout: "/var/log/nginx/b.log\n"}, nil
		case strings.HasPrefix(cmd, "test -f "):
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.Contains(cmd, "a.log"):
			return sshclient.RunResult{
				Stdout: strings.Repeat("x", 1100) + "\n",
				Stderr: "\nrlog-exit:0\n",
			}, nil
		default:
			return sshclient.RunResult{Stderr: "\nrlog-exit:1\n"}, nil
		}
	})
	res, err := r.Grep(context.Background(), GrepRequest{
		Host:       "prod",
		Path:       "/var/log/nginx",
		Pattern:    "x",
		Latest:     true,
		MaxMatches: 1,
	})
	if err != nil {
		t.Fatalf("Grep dir failed: %v", err)
	}
	if !res.Truncated {
		t.Errorf("expected Truncated=true, got %+v", res)
	}
	joinedNotes := strings.Join(res.Notes, " | ")
	if !strings.Contains(joinedNotes, "single line exceeded max_bytes") {
		t.Errorf("expected fileNotes preserved in Notes, got %q", joinedNotes)
	}
}

func TestGrepDirHitExactMatchLimitWithMoreFiles(t *testing.T) {
	r, _ := newTestReader(t, func(cmd string, _ int64) (sshclient.RunResult, error) {
		switch {
		case cmd == "realpath -e -- '/var/log/nginx'":
			return sshclient.RunResult{Stdout: "/var/log/nginx\n"}, nil
		case cmd == "test -d '/var/log/nginx'":
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.HasPrefix(cmd, "find "):
			return sshclient.RunResult{Stdout: "200\tf\t10\ta.log\x00100\tf\t10\tb.log\x00"}, nil
		case strings.HasPrefix(cmd, "realpath -e -- '/var/log/nginx/a.log'"):
			return sshclient.RunResult{Stdout: "/var/log/nginx/a.log\n"}, nil
		case strings.HasPrefix(cmd, "test -f "):
			return sshclient.RunResult{ExitCode: 0}, nil
		case strings.Contains(cmd, "a.log"):
			return sshclient.RunResult{Stdout: "1:ERROR one\n", Stderr: "\nrlog-exit:0\n"}, nil
		default:
			return sshclient.RunResult{Stderr: "\nrlog-exit:1\n"}, nil
		}
	})
	res, err := r.Grep(context.Background(), GrepRequest{
		Host:       "prod",
		Path:       "/var/log/nginx",
		Pattern:    "ERROR",
		MaxMatches: 1,
	})
	if err != nil {
		t.Fatalf("Grep dir failed: %v", err)
	}
	if !res.Truncated || !strings.Contains(strings.Join(res.Notes, " | "), "match limit reached") {
		t.Errorf("expected Truncated=true and match limit note when file 2 remains, got %+v", res)
	}
}

func TestRealShellDamagedGzUnreadableAndSymlinkDedup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX /bin/sh + GNU coreutils test")
	}
	dir := t.TempDir()
	logA := filepath.Join(dir, "app_a.log")
	unreadable := filepath.Join(dir, "secret.log")
	badGz := filepath.Join(dir, "bad.log.gz")
	if err := os.WriteFile(logA, []byte("1:ERROR in a\n"), 0o600); err != nil {
		t.Fatalf("write logA: %v", err)
	}
	if err := os.WriteFile(unreadable, []byte("ERROR hidden\n"), 0o000); err != nil {
		t.Fatalf("write unreadable: %v", err)
	}
	if err := os.WriteFile(badGz, []byte("not a valid gzip stream"), 0o600); err != nil {
		t.Fatalf("write badGz: %v", err)
	}
	if err := os.Symlink(logA, filepath.Join(dir, "current.log")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	tr := true
	cfg := &config.Config{
		Defaults: config.Defaults{
			ConnectTimeout: 5 * time.Second,
			CmdTimeout:     10 * time.Second,
			MaxLines:       50,
			MaxBytes:       4096,
			RedactSecrets:  &tr,
		},
		RedactPatterns: config.DefaultRedactPatterns,
		Hosts: map[string]config.HostConfig{
			"local": {Hostname: "127.0.0.1", Port: 22, User: "u", AllowedPaths: []string{dir}},
		},
	}
	red, _ := redact.New(true, cfg.RedactPatterns)
	r := &Reader{Cfg: cfg, Runner: &localShellRunner{}, Redactor: red, Mode: "cli"}

	if _, err := r.Tail(context.Background(), TailRequest{Host: "local", Path: badGz, Lines: 5}); err == nil {
		t.Errorf("expected damaged .gz to return an error")
	}

	res, err := r.Grep(context.Background(), GrepRequest{Host: "local", Path: dir, Pattern: "ERROR", Glob: "*.log"})
	if err != nil {
		t.Fatalf("grepDir failed: %v", err)
	}
	if strings.Count(res.Content, "ERROR in a") != 1 {
		t.Errorf("expected symlinked app_a.log to be searched only once, got %q", res.Content)
	}
	if os.Geteuid() != 0 && !strings.Contains(strings.Join(res.Notes, " | "), "no permission") {
		t.Errorf("expected unreadable file skip note, got %+v", res.Notes)
	}
}
