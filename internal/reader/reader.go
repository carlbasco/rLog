package reader

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"rlog/internal/audit"
	"rlog/internal/config"
	"rlog/internal/policy"
	"rlog/internal/redact"
	"rlog/internal/sshclient"
)

const (
	defaultListLimit    = 100
	maxListLimit        = 1000
	defaultLines        = 100
	defaultGrepMatches  = 50
	maxGrepMatches      = 500
	maxGrepContext      = 5
	defaultGrepMaxFiles = 10
	maxGrepMaxFiles     = 50
	maxListingBytes     = 4 * 1024 * 1024
	exitSentinelPrefix  = "rlog-exit:"
	runByteOverhead     = 1024
)

var unsupportedExts = []string{".bz2", ".xz", ".zst", ".zip"}

// RemoteError wraps a redacted remote command failure safe to surface in MCP.
type RemoteError struct {
	Msg string
}

func (e *RemoteError) Error() string {
	return e.Msg
}

func IsRemoteError(err error) bool {
	var re *RemoteError
	return errors.As(err, &re)
}

type HostInfo struct {
	Name            string   `json:"name"`
	User            string   `json:"user,omitempty"`
	AllowedUsers    []string `json:"allowed_users,omitempty"`
	AllowedPaths    []string `json:"allowed_paths"`
	AllowedServices []string `json:"allowed_services,omitempty"`
	Note            string   `json:"note,omitempty"`
}

type ReadResult struct {
	Host      string   `json:"host"`
	Target    string   `json:"target"`
	Truncated bool     `json:"truncated"`
	Redacted  bool     `json:"redacted"`
	Bytes     int      `json:"bytes"`
	Content   string   `json:"content"`
	Notes     []string `json:"notes,omitempty"`
}

type ListRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Dir   string `json:"dir,omitempty" jsonschema:"Remote directory inside allowed_paths (defaults to first allowed path)"`
	Glob  string `json:"glob,omitempty" jsonschema:"Optional filename glob filter (e.g. *.log)"`
	Limit int    `json:"limit,omitempty" jsonschema:"Maximum number of entries to return (default 100, max 1000)"`
}

type TailRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path  string `json:"path" jsonschema:"Absolute remote log file path (.gz supported)"`
	Lines int    `json:"lines,omitempty" jsonschema:"Number of trailing lines (default 100)"`
}

type HeadRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path  string `json:"path" jsonschema:"Absolute remote log file path (.gz supported)"`
	Lines int    `json:"lines,omitempty" jsonschema:"Number of leading lines (default 100)"`
}

type ReadRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path  string `json:"path" jsonschema:"Absolute remote log file path (.gz supported)"`
	Start int    `json:"start" jsonschema:"1-indexed start line number"`
	End   int    `json:"end,omitempty" jsonschema:"Optional 1-indexed inclusive end line number"`
}

type GrepRequest struct {
	Host         string `json:"host" jsonschema:"Configured host alias"`
	User         string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path         string `json:"path" jsonschema:"Absolute remote log file or directory path (non-recursive; .gz uses zgrep)"`
	Pattern      string `json:"pattern" jsonschema:"Extended regex (\\d is not supported, use [0-9]). For text with symbols such as foo(bar), use fixed_strings."`
	Glob         string `json:"glob,omitempty" jsonschema:"Filename glob filter when searching a directory (e.g. app_*.log*)"`
	Latest       bool   `json:"latest,omitempty" jsonschema:"Return the last matches in each file instead of the first"`
	MaxFiles     int    `json:"max_files,omitempty" jsonschema:"Maximum newest files to search in a directory (default 10, max 50)"`
	IgnoreCase   bool   `json:"ignore_case,omitempty" jsonschema:"Case-insensitive match"`
	FixedStrings bool   `json:"fixed_strings,omitempty" jsonschema:"Treat pattern as literal text"`
	Context      int    `json:"context,omitempty" jsonschema:"Context lines around each match (max 5)"`
	MaxMatches   int    `json:"max_matches,omitempty" jsonschema:"Maximum matching lines across the whole search (default 50, max 500)"`
}

type JournalRequest struct {
	Host     string `json:"host" jsonschema:"Configured host alias"`
	User     string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Service  string `json:"service" jsonschema:"Allowlisted systemd service name"`
	Lines    int    `json:"lines,omitempty" jsonschema:"Number of journal entries (default 100)"`
	Since    string `json:"since,omitempty" jsonschema:"Optional journalctl --since expression"`
	Priority string `json:"priority,omitempty" jsonschema:"Optional priority level (emerg..debug, error/warn accepted, or 0..7)"`
}

type StatusRequest struct {
	Host string `json:"host" jsonschema:"Configured host alias"`
	User string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
}

type ServiceStatusRequest struct {
	Host    string `json:"host" jsonschema:"Configured host alias"`
	User    string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Service string `json:"service" jsonschema:"Allowlisted systemd service name"`
}

type Reader struct {
	Cfg             *config.Config
	Runner          sshclient.Runner
	Redactor        *redact.Redactor
	Audit           *audit.Logger
	Mode            string // "cli" or "mcp"
	TimeoutOverride time.Duration
}

type dirEntry struct {
	mtime float64
	typ   string
	size  int64
	name  string
}

func (r *Reader) Hosts() []HostInfo {
	names := make([]string, 0, len(r.Cfg.Hosts))
	for name := range r.Cfg.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]HostInfo, 0, len(names))
	for _, name := range names {
		h := r.Cfg.Hosts[name]
		paths := append([]string(nil), h.AllowedPaths...)
		hasUserPlaceholder := false
		for i, p := range paths {
			if strings.Contains(p, "{user}") {
				hasUserPlaceholder = true
				if h.User != "" {
					paths[i] = strings.ReplaceAll(p, "{user}", h.User)
				}
			}
		}
		note := ""
		if hasUserPlaceholder && len(h.AllowedUsers) > 0 {
			if h.User == "" {
				note = "allowed_paths use {user}; pass user to expand"
			} else {
				note = fmt.Sprintf("allowed_paths shown for default user %q; passing user overrides {user}", h.User)
			}
		}
		out = append(out, HostInfo{
			Name:            name,
			User:            h.User,
			AllowedUsers:    append([]string(nil), h.AllowedUsers...),
			AllowedPaths:    paths,
			AllowedServices: append([]string(nil), h.AllowedServices...),
			Note:            note,
		})
	}
	return out
}

func (r *Reader) resolveHost(alias, requestedUser string) (config.HostConfig, error) {
	hostCfg, err := policy.ValidateHost(r.Cfg, alias)
	if err != nil {
		return config.HostConfig{}, err
	}
	origUser := hostCfg.User
	user, err := policy.ValidateUser(hostCfg, requestedUser)
	if err != nil {
		return config.HostConfig{}, err
	}
	hostCfg.Alias = alias
	hostCfg.DefaultUser = origUser
	hostCfg.User = user

	expandedPaths, err := hostCfg.ExpandAllowedPaths(user)
	if err != nil {
		return config.HostConfig{}, &policy.PolicyError{Msg: err.Error()}
	}
	hostCfg.AllowedPaths = expandedPaths
	return hostCfg, nil
}

type runnerSession struct {
	runner sshclient.Runner
	host   config.HostConfig
}

func (s *runnerSession) Run(ctx context.Context, cmd string, maxBytes int64) (sshclient.RunResult, error) {
	return s.runner.Run(ctx, s.host, cmd, maxBytes)
}

func (s *runnerSession) Close() error {
	return nil
}

func (r *Reader) openSession(ctx context.Context, hostCfg config.HostConfig) (sshclient.Session, error) {
	if opener, ok := r.Runner.(sshclient.SessionOpener); ok {
		return opener.OpenSession(ctx, hostCfg)
	}
	return &runnerSession{runner: r.Runner, host: hostCfg}, nil
}

func (r *Reader) timeoutLabelAndDuration() (string, time.Duration) {
	timeout := r.Cfg.Defaults.CmdTimeout
	label := fmt.Sprintf("timed out after %s (cmd_timeout in config.yaml)", timeout)
	if r.TimeoutOverride > 0 && r.TimeoutOverride < timeout {
		timeout = r.TimeoutOverride
		label = fmt.Sprintf("timed out after %s (--timeout)", timeout)
	}
	if r.Mode == "mcp" {
		label += "; try a narrower search, fewer lines, or a smaller time window"
	}
	return label, timeout
}

func (r *Reader) timeoutErr(err error) error {
	label, _ := r.timeoutLabelAndDuration()
	return &sshclient.ClientError{PublicMsg: label, Err: err}
}

func (r *Reader) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	label, timeout := r.timeoutLabelAndDuration()
	ctx = sshclient.WithTimeoutLabel(ctx, label)
	return context.WithTimeout(ctx, timeout)
}

func remainingTimeoutSeconds(ctx context.Context) (int, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, nil
	}
	rem := time.Until(deadline)
	if rem <= 0 {
		return 0, context.DeadlineExceeded
	}
	secs := int(math.Ceil(rem.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return secs, nil
}

func (r *Reader) wrapCommand(ctx context.Context, cmd, pipeTail string) (string, error) {
	secs, err := remainingTimeoutSeconds(ctx)
	if err != nil {
		return "", r.timeoutErr(err)
	}
	inner := cmd
	if secs > 0 {
		inner = fmt.Sprintf("if command -v timeout >/dev/null 2>&1; then timeout %d %s; else %s; fi", secs, cmd, cmd)
	}
	wrapped := fmt.Sprintf("{ %s; printf '\\n%s%%d\\n' $? >&2; }", inner, exitSentinelPrefix)
	if pipeTail != "" {
		return wrapped + " | " + pipeTail, nil
	}
	return wrapped, nil
}

func parseExitSentinel(stderr string) (code int, cleanStderr string, found bool) {
	lines := strings.Split(stderr, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if strings.HasPrefix(trimmed, exitSentinelPrefix) {
			numStr := strings.TrimPrefix(trimmed, exitSentinelPrefix)
			n, err := strconv.Atoi(numStr)
			if err == nil {
				remaining := append([]string(nil), lines[:i]...)
				if i+1 < len(lines) {
					remaining = append(remaining, lines[i+1:]...)
				}
				return n, strings.Join(remaining, "\n"), true
			}
		}
	}
	return 0, stderr, false
}

func filterStderrWarnings(stderr string, red *redact.Redactor) []string {
	var out []string
	for _, line := range strings.Split(stderr, "\n") {
		msg := strings.TrimSpace(line)
		if msg == "" {
			continue
		}
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "setlocale") ||
			strings.Contains(lower, "lc_all") ||
			strings.Contains(lower, "lc_ctype") ||
			strings.HasPrefix(lower, "mesg:") ||
			strings.Contains(lower, "stdin: is not a tty") ||
			strings.Contains(lower, "term environment variable not set") {
			continue
		}
		if red != nil {
			msg, _ = red.Redact(msg)
		}
		if len(msg) > 256 {
			msg = truncateUTF8(msg, 256)
		}
		out = append(out, msg)
		if len(out) >= 5 {
			break
		}
	}
	return out
}

func unsupportedCompression(p string) (string, bool) {
	lower := strings.ToLower(p)
	for _, ext := range unsupportedExts {
		if strings.HasSuffix(lower, ext) {
			return fmt.Sprintf("unsupported compression (%s)", ext), true
		}
	}
	return "", false
}

func isTransportOrTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	_, isClient := sshclient.PublicMessage(err)
	return isClient
}

func (r *Reader) List(ctx context.Context, req ListRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "ls", req.Dir, "", 0, false, err, start)
		return ReadResult{}, err
	}
	dir := req.Dir
	if dir == "" {
		dir = hostCfg.AllowedPaths[0]
	}
	if err = policy.ValidateGlob(req.Glob); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "ls", dir, "", 0, false, err, start)
		return ReadResult{}, err
	}
	var notes []string
	truncated := false
	limit := policy.ClampInt(req.Limit, defaultListLimit, maxListLimit)
	if req.Limit > maxListLimit {
		truncated = true
		notes = append(notes, fmt.Sprintf("requested limit %d; reduced to max (%d)", req.Limit, maxListLimit))
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "ls", dir, "", 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, dir)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "ls", dir, "", 0, false, err, start)
		return ReadResult{}, err
	}

	dirCheck, dirErr := sess.Run(ctx, "test -d "+policy.ShellQuote(resolved), 1024)
	if dirErr != nil {
		r.recordAudit(req.Host, hostCfg.User, "ls", resolved, "", 0, false, dirErr, start)
		return ReadResult{}, dirErr
	}
	if dirCheck.ExitCode != 0 {
		err = &RemoteError{Msg: "path is not a directory"}
		r.recordAudit(req.Host, hostCfg.User, "ls", resolved, "", 0, false, err, start)
		return ReadResult{}, err
	}

	entries, err := r.listDirEntries(ctx, sess, resolved)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "ls", resolved, "", 0, false, err, start)
		return ReadResult{}, err
	}

	var matched []dirEntry
	for _, e := range entries {
		if req.Glob != "" {
			ok, matchErr := path.Match(req.Glob, e.name)
			if matchErr != nil || !ok {
				continue
			}
		}
		matched = append(matched, e)
	}
	if len(matched) == 0 {
		notes = append(notes, "no entries matched")
		result := r.finalize(req.Host, resolved, "", truncated, notes)
		r.recordAudit(req.Host, hostCfg.User, "ls", resolved, "", result.Bytes, result.Truncated, nil, start)
		return result, nil
	}

	totalMatched := len(matched)
	if totalMatched > limit {
		matched = matched[:limit]
		truncated = true
		notes = append(notes, fmt.Sprintf("showing newest %d of %d matching entries", limit, totalMatched))
	}

	var b strings.Builder
	maxBytes := r.Cfg.Defaults.MaxBytes
	for i, e := range matched {
		line := formatDirEntry(e) + "\n"
		if int64(b.Len()+len(line)) > maxBytes {
			truncated = true
			notes = append(notes, fmt.Sprintf("output exceeded max_bytes (%d); showing newest %d of %d matching entries", maxBytes, i, totalMatched))
			break
		}
		b.WriteString(line)
	}

	result := r.finalize(req.Host, resolved, b.String(), truncated, notes)
	r.recordAudit(req.Host, hostCfg.User, "ls", resolved, "", result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) listDirEntries(ctx context.Context, sess sshclient.Session, dir string) ([]dirEntry, error) {
	cmd := "find " + policy.ShellQuote(dir) + ` -mindepth 1 -maxdepth 1 -printf '%T@\t%y\t%s\t%f\0'`
	res, err := sess.Run(ctx, cmd, maxListingBytes)
	if err != nil {
		return nil, err
	}
	if res.Truncated {
		return nil, &RemoteError{Msg: "directory listing exceeded 4 MB; narrow the directory or pass --glob"}
	}
	if res.ExitCode != 0 {
		return nil, r.remoteCmdError("ls", res)
	}
	entries := parseFindOutput(res.Stdout)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].mtime != entries[j].mtime {
			return entries[i].mtime > entries[j].mtime
		}
		return entries[i].name < entries[j].name
	})
	return entries, nil
}

func parseFindOutput(stdout string) []dirEntry {
	if stdout == "" {
		return nil
	}
	var out []dirEntry
	for _, rec := range strings.Split(stdout, "\x00") {
		if rec == "" {
			continue
		}
		parts := strings.SplitN(rec, "\t", 4)
		if len(parts) != 4 || parts[3] == "" {
			continue
		}
		mtime, _ := strconv.ParseFloat(parts[0], 64)
		size, _ := strconv.ParseInt(parts[2], 10, 64)
		out = append(out, dirEntry{
			mtime: mtime,
			typ:   parts[1],
			size:  size,
			name:  parts[3],
		})
	}
	return out
}

func formatDirEntry(e dirEntry) string {
	ts := time.Unix(int64(e.mtime), 0).UTC().Format("2006-01-02 15:04:05")
	return fmt.Sprintf("%s\t%s\t%s\t%s", e.typ, formatSize(e.size), ts, e.name)
}

func formatSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%dB", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 5; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%c", float64(n)/float64(div), "KMGTPE"[exp])
}

func (r *Reader) Tail(ctx context.Context, req TailRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "tail", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	var notes []string
	truncated := false
	lines := policy.ClampInt(req.Lines, defaultLines, r.Cfg.Defaults.MaxLines)
	if req.Lines > r.Cfg.Defaults.MaxLines {
		truncated = true
		notes = append(notes, fmt.Sprintf("requested %d lines; reduced to max_lines (%d)", req.Lines, r.Cfg.Defaults.MaxLines))
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "tail", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "tail", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	if err = r.checkReadableRegularFile(ctx, sess, resolved); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "tail", resolved, "", 0, false, err, start)
		return ReadResult{}, err
	}

	maxBytes := r.Cfg.Defaults.MaxBytes
	var cmd string
	var pipeTail string
	if isGzip(resolved) {
		cmd = fmt.Sprintf("gzip -dc -- %s", policy.ShellQuote(resolved))
		pipeTail = fmt.Sprintf("tail -n %d | tail -c %d", lines, maxBytes+1)
	} else {
		cmd = fmt.Sprintf("tail -n %d -- %s", lines, policy.ShellQuote(resolved))
		pipeTail = fmt.Sprintf("tail -c %d", maxBytes+1)
	}
	return r.runWrapped(ctx, sess, req.Host, hostCfg.User, "tail", resolved, "", cmd, pipeTail, true, nil, truncated, notes, start)
}

func (r *Reader) Head(ctx context.Context, req HeadRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "head", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	var notes []string
	truncated := false
	lines := policy.ClampInt(req.Lines, defaultLines, r.Cfg.Defaults.MaxLines)
	if req.Lines > r.Cfg.Defaults.MaxLines {
		truncated = true
		notes = append(notes, fmt.Sprintf("requested %d lines; reduced to max_lines (%d)", req.Lines, r.Cfg.Defaults.MaxLines))
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "head", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "head", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	if err = r.checkReadableRegularFile(ctx, sess, resolved); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "head", resolved, "", 0, false, err, start)
		return ReadResult{}, err
	}

	maxBytes := r.Cfg.Defaults.MaxBytes
	var cmd string
	var pipeTail string
	var allowExit func(int, bool) bool
	if isGzip(resolved) {
		cmd = fmt.Sprintf("gzip -dc -- %s", policy.ShellQuote(resolved))
		pipeTail = fmt.Sprintf("head -n %d | head -c %d", lines, maxBytes+1)
		allowExit = func(code int, _ bool) bool { return code == 141 }
	} else {
		cmd = fmt.Sprintf("head -n %d -- %s", lines, policy.ShellQuote(resolved))
		pipeTail = fmt.Sprintf("head -c %d", maxBytes+1)
		allowExit = func(code int, byteCut bool) bool { return code == 141 && byteCut }
	}
	return r.runWrapped(ctx, sess, req.Host, hostCfg.User, "head", resolved, "", cmd, pipeTail, false, allowExit, truncated, notes, start)
}

func (r *Reader) Read(ctx context.Context, req ReadRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "read", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	if req.Start < 1 {
		err = &policy.PolicyError{Msg: "start line must be >= 1"}
		r.recordAudit(req.Host, hostCfg.User, "read", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	var notes []string
	truncated := false
	end := req.End
	if end <= 0 {
		if req.Start > math.MaxInt-(r.Cfg.Defaults.MaxLines-1) {
			end = math.MaxInt
		} else {
			end = req.Start + r.Cfg.Defaults.MaxLines - 1
		}
	}
	if end < req.Start {
		err = &policy.PolicyError{Msg: "end line must be >= start line"}
		r.recordAudit(req.Host, hostCfg.User, "read", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	if end-req.Start >= r.Cfg.Defaults.MaxLines {
		origEnd := end
		end = req.Start + r.Cfg.Defaults.MaxLines - 1
		truncated = true
		notes = append(notes, fmt.Sprintf("requested lines %d-%d; reduced to max_lines (%d), reading %d-%d", req.Start, origEnd, r.Cfg.Defaults.MaxLines, req.Start, end))
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "read", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "read", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	if err = r.checkReadableRegularFile(ctx, sess, resolved); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "read", resolved, "", 0, false, err, start)
		return ReadResult{}, err
	}

	maxBytes := r.Cfg.Defaults.MaxBytes
	var cmd string
	var pipeTail string
	var allowExit func(int, bool) bool
	// `;Nq` makes sed stop immediately after printing line `end` instead of scanning to EOF.
	if isGzip(resolved) {
		cmd = fmt.Sprintf("gzip -dc -- %s", policy.ShellQuote(resolved))
		pipeTail = fmt.Sprintf("sed -n '%d,%dp;%dq' | head -c %d", req.Start, end, end, maxBytes+1)
		allowExit = func(code int, _ bool) bool { return code == 141 }
	} else {
		cmd = fmt.Sprintf("sed -n '%d,%dp;%dq' -- %s", req.Start, end, end, policy.ShellQuote(resolved))
		pipeTail = fmt.Sprintf("head -c %d", maxBytes+1)
		allowExit = func(code int, byteCut bool) bool { return code == 141 && byteCut }
	}
	res, err := r.runWrapped(ctx, sess, req.Host, hostCfg.User, "read", resolved, "", cmd, pipeTail, false, allowExit, truncated, notes, start)
	if err != nil {
		return ReadResult{}, err
	}
	if res.Content == "" {
		res.Notes = append(res.Notes, fmt.Sprintf("no lines found at or after line %d (past end of file)", req.Start))
	}
	return res, nil
}

func (r *Reader) checkReadableRegularFile(ctx context.Context, sess sshclient.Session, resolved string) error {
	if msg, unsupported := unsupportedCompression(resolved); unsupported {
		return &RemoteError{Msg: msg}
	}
	fc, err := sess.Run(ctx, "test -f "+policy.ShellQuote(resolved), 1024)
	if err != nil {
		return err
	}
	if fc.ExitCode != 0 {
		return &RemoteError{Msg: "path is not a regular file"}
	}
	return nil
}

func isGzip(p string) bool {
	return strings.HasSuffix(strings.ToLower(p), ".gz")
}

func buildGrepCmd(resolved, pattern string, ignoreCase, fixedStrings bool, ctxLines, maxMatches int, latest bool) (cmd, pipeTail string) {
	bin := "grep"
	if isGzip(resolved) {
		bin = "zgrep"
	}
	args := []string{bin, "-n", "-a"}
	if fixedStrings {
		args = append(args, "-F")
	} else {
		args = append(args, "-E")
	}
	if !latest {
		args = append(args, fmt.Sprintf("-m %d", maxMatches+1))
	}
	if ignoreCase {
		args = append(args, "-i")
	}
	if ctxLines > 0 {
		args = append(args, fmt.Sprintf("-C %d", ctxLines))
	}
	args = append(args, "--", policy.ShellQuote(pattern), policy.ShellQuote(resolved))
	cmd = strings.Join(args, " ")
	if latest {
		tailLines := maxMatches + 1
		if ctxLines > 0 {
			tailLines = (maxMatches + 1) * (2*ctxLines + 2)
		}
		pipeTail = fmt.Sprintf("tail -n %d", tailLines)
	}
	return cmd, pipeTail
}

func (r *Reader) Grep(ctx context.Context, req GrepRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "grep", req.Path, req.Pattern, 0, false, err, start)
		return ReadResult{}, err
	}
	if err = policy.ValidatePattern(req.Pattern); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", req.Path, "", 0, false, err, start)
		return ReadResult{}, err
	}
	if err = policy.ValidateGlob(req.Glob); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", req.Path, req.Pattern, 0, false, err, start)
		return ReadResult{}, err
	}
	var notes []string
	truncated := false
	maxMatches := policy.ClampInt(req.MaxMatches, defaultGrepMatches, maxGrepMatches)
	if req.MaxMatches > maxGrepMatches {
		truncated = true
		notes = append(notes, fmt.Sprintf("requested max_matches %d; reduced to max (%d)", req.MaxMatches, maxGrepMatches))
	}
	maxFiles := policy.ClampInt(req.MaxFiles, defaultGrepMaxFiles, maxGrepMaxFiles)
	if req.MaxFiles > maxGrepMaxFiles {
		truncated = true
		notes = append(notes, fmt.Sprintf("requested max_files %d; reduced to max (%d)", req.MaxFiles, maxGrepMaxFiles))
	}
	ctxLines := req.Context
	if ctxLines < 0 {
		ctxLines = 0
	}
	if ctxLines > maxGrepContext {
		ctxLines = maxGrepContext
		truncated = true
		notes = append(notes, fmt.Sprintf("requested context %d; reduced to max (%d)", req.Context, maxGrepContext))
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", req.Path, req.Pattern, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", req.Path, req.Pattern, 0, false, err, start)
		return ReadResult{}, err
	}

	dirCheck, dirErr := sess.Run(ctx, "test -d "+policy.ShellQuote(resolved), 1024)
	if dirErr != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", resolved, req.Pattern, 0, false, dirErr, start)
		return ReadResult{}, dirErr
	}
	if dirCheck.ExitCode == 0 {
		return r.grepDir(ctx, sess, hostCfg, req, resolved, ctxLines, maxMatches, maxFiles, truncated, notes, start)
	}

	if err = r.checkReadableRegularFile(ctx, sess, resolved); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", resolved, req.Pattern, 0, false, err, start)
		return ReadResult{}, err
	}

	maxBytes := r.Cfg.Defaults.MaxBytes
	cmd, stagePipe := buildGrepCmd(resolved, req.Pattern, req.IgnoreCase, req.FixedStrings, ctxLines, maxMatches, req.Latest)
	var pipeTail string
	if req.Latest {
		pipeTail = fmt.Sprintf("%s | tail -c %d", stagePipe, maxBytes+1)
	} else {
		pipeTail = fmt.Sprintf("head -c %d", maxBytes+1)
	}
	wrapped, err := r.wrapCommand(ctx, cmd, pipeTail)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", resolved, req.Pattern, 0, false, err, start)
		return ReadResult{}, err
	}

	res, runErr := sess.Run(ctx, wrapped, maxBytes+runByteOverhead)
	if runErr != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", resolved, req.Pattern, 0, false, runErr, start)
		return ReadResult{}, runErr
	}
	content, byteCut, exitCode, cleanStderr, cmdErr := r.interpretWrappedResult(ctx, "grep", res, maxBytes, req.Latest, func(code int, cut bool) bool {
		return code == 1 || (code == 141 && !req.Latest && cut)
	}, &notes)
	if cmdErr != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", resolved, req.Pattern, 0, false, cmdErr, start)
		return ReadResult{}, cmdErr
	}
	if byteCut {
		truncated = true
	}
	if exitCode == 1 {
		content = ""
	}
	if content != "" {
		var hitLimit bool
		if req.Latest {
			content, hitLimit = trimGrepLatest(content, maxMatches, ctxLines, byteCut)
		} else {
			content, hitLimit = trimGrepFirst(content, maxMatches, ctxLines)
		}
		if hitLimit {
			truncated = true
			notes = append(notes, fmt.Sprintf("match limit reached (%d); refine pattern or pass a larger max_matches", maxMatches))
		}
	}
	if exitCode != 0 && exitCode != 1 && (exitCode != 141 || req.Latest || !byteCut) {
		notes = append(notes, fmt.Sprintf("grep exited with code %d; returning partial output", exitCode))
	}
	notes = append(notes, filterStderrWarnings(cleanStderr, r.Redactor)...)

	result := r.finalize(req.Host, resolved, content, truncated, notes)
	r.recordAudit(req.Host, hostCfg.User, "grep", resolved, req.Pattern, result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) grepDir(
	ctx context.Context,
	sess sshclient.Session,
	hostCfg config.HostConfig,
	req GrepRequest,
	dir string,
	ctxLines, maxMatches, maxFiles int,
	truncated bool,
	notes []string,
	start time.Time,
) (ReadResult, error) {
	entries, err := r.listDirEntries(ctx, sess, dir)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, 0, false, err, start)
		return ReadResult{}, err
	}

	skipCounts := make(map[string]int)
	var candidateFiles []string
	for _, e := range entries {
		if e.typ == "d" {
			skipCounts["subfolder"]++
			continue
		}
		if req.Glob != "" {
			ok, matchErr := path.Match(req.Glob, e.name)
			if matchErr != nil || !ok {
				continue
			}
		}
		candidateFiles = append(candidateFiles, e.name)
	}

	if len(candidateFiles) == 0 {
		notes = append(notes, "no matching files found in directory")
		if len(skipCounts) > 0 {
			notes = append(notes, formatSkipNotes(skipCounts))
		}
		result := r.finalize(req.Host, dir, "", truncated, notes)
		r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, result.Bytes, result.Truncated, nil, start)
		return result, nil
	}

	totalCandidates := len(candidateFiles)
	if totalCandidates > maxFiles {
		candidateFiles = candidateFiles[:maxFiles]
		truncated = true
	}

	var b strings.Builder
	remainingBytes := r.Cfg.Defaults.MaxBytes
	remainingMatches := maxMatches
	var firstErr error
	searchedFiles := 0
	seenReal := make(map[string]bool)
	hitMatchLimit := false

	for idx, name := range candidateFiles {
		if remainingMatches <= 0 || remainingBytes <= 0 {
			if remainingBytes <= 0 {
				truncated = true
			}
			if remainingMatches <= 0 && idx < len(candidateFiles) {
				truncated = true
				hitMatchLimit = true
			}
			break
		}
		if msg, unsupported := unsupportedCompression(name); unsupported {
			skipCounts[msg]++
			continue
		}
		candidate := path.Join(dir, name)
		realFile, rpErr := r.resolveSafePath(ctx, sess, hostCfg, candidate)
		if rpErr != nil {
			if isTransportOrTimeoutErr(rpErr) {
				r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, 0, truncated, rpErr, start)
				return ReadResult{}, rpErr
			}
			var pe *policy.PolicyError
			lowerRP := strings.ToLower(rpErr.Error())
			switch {
			case errors.As(rpErr, &pe) && pe.SymlinkEscape:
				skipCounts["outside allowed_paths"]++
			case strings.Contains(lowerRP, "permission denied"):
				skipCounts["no permission"]++
			case strings.Contains(lowerRP, "no such file"):
				skipCounts["file gone"]++
			default:
				skipCounts["unreadable"]++
			}
			if firstErr == nil {
				firstErr = rpErr
			}
			continue
		}
		if seenReal[realFile] {
			skipCounts["duplicate symlink"]++
			continue
		}
		seenReal[realFile] = true

		fileCheck, fcErr := sess.Run(ctx, "test -f "+policy.ShellQuote(realFile), 1024)
		if fcErr != nil {
			if isTransportOrTimeoutErr(fcErr) {
				r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, 0, truncated, fcErr, start)
				return ReadResult{}, fcErr
			}
			skipCounts["unreadable"]++
			if firstErr == nil {
				firstErr = fcErr
			}
			continue
		}
		if fileCheck.ExitCode != 0 {
			skipCounts["not a regular file"]++
			continue
		}

		cmd, stagePipe := buildGrepCmd(realFile, req.Pattern, req.IgnoreCase, req.FixedStrings, ctxLines, remainingMatches, req.Latest)
		var pipeTail string
		if req.Latest {
			pipeTail = fmt.Sprintf("%s | tail -c %d", stagePipe, remainingBytes+1)
		} else {
			pipeTail = fmt.Sprintf("head -c %d", remainingBytes+1)
		}
		wrapped, wrapErr := r.wrapCommand(ctx, cmd, pipeTail)
		if wrapErr != nil {
			r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, 0, truncated, wrapErr, start)
			return ReadResult{}, wrapErr
		}
		res, runErr := sess.Run(ctx, wrapped, remainingBytes+runByteOverhead)
		if runErr != nil {
			r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, 0, truncated, runErr, start)
			return ReadResult{}, runErr
		}
		var fileNotes []string
		content, byteCut, exitCode, cleanStderr, cmdErr := r.interpretWrappedResult(ctx, "grep", res, remainingBytes, req.Latest, func(code int, cut bool) bool {
			return code == 1 || (code == 141 && !req.Latest && cut)
		}, &fileNotes)
		if cmdErr != nil {
			if isTransportOrTimeoutErr(cmdErr) {
				r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, 0, truncated, cmdErr, start)
				return ReadResult{}, cmdErr
			}
			if firstErr == nil {
				firstErr = cmdErr
			}
			lowerErr := strings.ToLower(cmdErr.Error())
			switch {
			case strings.Contains(lowerErr, "permission denied"):
				skipCounts["no permission"]++
			case strings.Contains(lowerErr, "no such file"):
				skipCounts["file gone"]++
			default:
				skipCounts["read error"]++
			}
			continue
		}
		searchedFiles++
		if exitCode == 1 {
			content = ""
		}
		if byteCut {
			truncated = true
		}
		notes = append(notes, fileNotes...)
		notes = append(notes, filterStderrWarnings(cleanStderr, r.Redactor)...)
		if exitCode != 0 && exitCode != 1 && (exitCode != 141 || req.Latest || !byteCut) {
			notes = append(notes, fmt.Sprintf("%s exited with code %d; returning partial output", name, exitCode))
		}
		if content == "" {
			continue
		}

		var hitLimit bool
		if req.Latest {
			content, hitLimit = trimGrepLatest(content, remainingMatches, ctxLines, byteCut)
		} else {
			content, hitLimit = trimGrepFirst(content, remainingMatches, ctxLines)
		}
		if hitLimit {
			truncated = true
			hitMatchLimit = true
		}
		lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
		prefixedLines := make([]string, 0, len(lines))
		for _, line := range lines {
			prefixedLines = append(prefixedLines, name+":"+line+"\n")
			if isGrepMatchLine(line) {
				remainingMatches--
			}
		}
		joined := strings.Join(prefixedLines, "")
		if int64(len(joined)) > remainingBytes {
			truncated = true
			if req.Latest {
				joined = dropLeadingLinesToFit(prefixedLines, remainingBytes)
				notes = append(notes, fmt.Sprintf("%s exceeded remaining max_bytes; dropped oldest matches from that file", name))
			} else {
				joined = truncateUTF8(joined, int(remainingBytes))
				notes = append(notes, "output exceeded max_bytes; kept the start (end was cut)")
			}
		}
		b.WriteString(joined)
		remainingBytes -= int64(len(joined))
	}

	if searchedFiles == 0 && totalCandidates > 0 {
		if firstErr == nil {
			firstErr = &RemoteError{Msg: "no candidate files could be read"}
		}
		r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, 0, truncated, firstErr, start)
		return ReadResult{}, firstErr
	}

	notes = append(notes, fmt.Sprintf("searched %d of %d matching files (non-recursive)", searchedFiles, totalCandidates))
	if len(skipCounts) > 0 {
		for reason := range skipCounts {
			if reason != "duplicate symlink" {
				truncated = true
				break
			}
		}
		notes = append(notes, formatSkipNotes(skipCounts))
	}
	if hitMatchLimit {
		notes = append(notes, fmt.Sprintf("match limit reached (%d)", maxMatches))
	}

	result := r.finalize(req.Host, dir, b.String(), truncated, notes)
	r.recordAudit(req.Host, hostCfg.User, "grep", dir, req.Pattern, result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func formatSkipNotes(counts map[string]int) string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	return "skipped: " + strings.Join(parts, ", ")
}

func dropLeadingLinesToFit(lines []string, maxBytes int64) string {
	var total int64
	startIdx := len(lines)
	for i := len(lines) - 1; i >= 0; i-- {
		if total+int64(len(lines[i])) > maxBytes {
			break
		}
		total += int64(len(lines[i]))
		startIdx = i
	}
	if startIdx == len(lines) && len(lines) > 0 {
		return tailUTF8(lines[len(lines)-1], int(maxBytes))
	}
	return strings.Join(lines[startIdx:], "")
}

func trimGrepFirst(content string, maxMatches, ctxLines int) (string, bool) {
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	// Count before trimming: a later match may follow a separator or more context
	// than we retain, so the output loop alone cannot detect omitted matches.
	totalMatches := 0
	for _, line := range lines {
		if isGrepMatchLine(line) {
			totalMatches++
		}
	}
	var out []string
	matches := 0
	hitLimit := totalMatches > maxMatches
	trailingLeft := 0
	for _, line := range lines {
		if matches >= maxMatches {
			if isGrepMatchLine(line) {
				break
			}
			if line == "--" || trailingLeft <= 0 {
				break
			}
			out = append(out, line)
			trailingLeft--
			continue
		}
		out = append(out, line)
		if isGrepMatchLine(line) {
			matches++
			trailingLeft = ctxLines
		}
	}
	if len(out) == 0 {
		return "", hitLimit
	}
	return strings.Join(out, "\n") + "\n", hitLimit
}

func trimGrepLatest(content string, maxMatches, ctxLines int, byteCut bool) (string, bool) {
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	totalMatches := 0
	matchIdx := make([]int, 0)
	for i, line := range lines {
		if isGrepMatchLine(line) {
			totalMatches++
			matchIdx = append(matchIdx, i)
		}
	}
	if len(matchIdx) == 0 {
		if byteCut && strings.TrimSpace(content) != "" {
			return content, true
		}
		return "", false
	}
	hitLimit := totalMatches > maxMatches
	firstKeepMatch := 0
	if len(matchIdx) > maxMatches {
		firstKeepMatch = len(matchIdx) - maxMatches
	}
	startIdx := matchIdx[firstKeepMatch]
	if ctxLines > 0 {
		added := 0
		for i := startIdx - 1; i >= 0 && added < ctxLines; i-- {
			if lines[i] == "--" || isGrepMatchLine(lines[i]) {
				break
			}
			startIdx = i
			added++
		}
	}
	kept := lines[startIdx:]
	for len(kept) > 0 && kept[0] == "--" {
		kept = kept[1:]
	}
	if len(kept) == 0 {
		return "", hitLimit
	}
	return strings.Join(kept, "\n") + "\n", hitLimit
}

func (r *Reader) Journal(ctx context.Context, req JournalRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "journal", req.Service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	service, err := policy.ValidateService(hostCfg, req.Service)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "journal", req.Service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	if err = policy.ValidateSince(req.Since); err != nil {
		r.recordAudit(req.Host, hostCfg.User, "journal", service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	normPrio, err := policy.NormalizePriority(req.Priority)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "journal", service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	var notes []string
	truncated := false
	lines := policy.ClampInt(req.Lines, defaultLines, r.Cfg.Defaults.MaxLines)
	if req.Lines > r.Cfg.Defaults.MaxLines {
		truncated = true
		notes = append(notes, fmt.Sprintf("requested %d lines; reduced to max_lines (%d)", req.Lines, r.Cfg.Defaults.MaxLines))
	}

	args := []string{"journalctl", "--no-pager", "-u", policy.ShellQuote(service)}
	maxBytes := r.Cfg.Defaults.MaxBytes
	var pipeTail string
	if req.Since != "" {
		args = append(args, "--since="+policy.ShellQuote(req.Since))
		pipeTail = fmt.Sprintf("tail -n %d | tail -c %d", lines+1, maxBytes+1)
	} else {
		args = append(args, fmt.Sprintf("-n %d", lines+1))
		pipeTail = fmt.Sprintf("tail -c %d", maxBytes+1)
	}
	if normPrio != "" {
		args = append(args, "--priority="+policy.ShellQuote(normPrio))
	}
	cmd := strings.Join(args, " ")

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "journal", service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	wrapped, err := r.wrapCommand(ctx, cmd, pipeTail)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "journal", service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	runRes, err := sess.Run(ctx, wrapped, maxBytes+runByteOverhead)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "journal", service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	content, byteCut, exitCode, cleanStderr, cmdErr := r.interpretWrappedResult(ctx, "journal", runRes, maxBytes, true, nil, &notes)
	if cmdErr != nil {
		r.recordAudit(req.Host, hostCfg.User, "journal", service, "", 0, false, cmdErr, start)
		return ReadResult{}, cmdErr
	}
	if byteCut {
		truncated = true
	}
	if exitCode != 0 {
		notes = append(notes, fmt.Sprintf("journal exited with code %d; returning partial output", exitCode))
	}
	notes = append(notes, filterStderrWarnings(cleanStderr, r.Redactor)...)
	if content != "" {
		trimmed := strings.TrimSuffix(content, "\n")
		parts := strings.Split(trimmed, "\n")
		if len(parts) > lines {
			parts = parts[len(parts)-lines:]
			content = strings.Join(parts, "\n") + "\n"
			truncated = true
			notes = append(notes, fmt.Sprintf("more than %d journal entries matched; kept the newest %d", lines, lines))
		}
	}
	res := r.finalize(req.Host, service, content, truncated, notes)
	r.recordAudit(req.Host, hostCfg.User, "journal", service, "", res.Bytes, res.Truncated, nil, start)
	return res, nil
}

// Status runs three strictly fixed, read-only health commands (no user-supplied args)
// separately over one SSH session so ForceCommand wrappers can allowlist each exact literal.
func (r *Reader) Status(ctx context.Context, req StatusRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "status", "system", "", 0, false, err, start)
		return ReadResult{}, err
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "status", "system", "", 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	checks := []struct {
		label string
		cmd   string
	}{
		{"uptime", "uptime"},
		{"disk", "df -h -l"},
		{"memory", "free -h"},
	}

	var b strings.Builder
	var notes []string
	remaining := r.Cfg.Defaults.MaxBytes
	truncated := false
	succeeded := 0
	var firstErr error

	for _, c := range checks {
		if remaining <= 0 {
			truncated = true
			notes = append(notes, "output exceeded max_bytes; kept the start (end was cut)")
			break
		}
		res, runErr := sess.Run(ctx, c.cmd, remaining)
		if runErr != nil {
			if isTransportOrTimeoutErr(runErr) {
				r.recordAudit(req.Host, hostCfg.User, "status", "system", "", 0, false, runErr, start)
				return ReadResult{}, runErr
			}
			if firstErr == nil {
				firstErr = runErr
			}
			notes = append(notes, fmt.Sprintf("%s failed: %v", c.label, runErr))
			continue
		}
		if res.ExitCode != 0 {
			cmdErr := r.remoteCmdError(c.label, res)
			if firstErr == nil {
				firstErr = cmdErr
			}
			notes = append(notes, cmdErr.Error())
			continue
		}
		succeeded++
		section := fmt.Sprintf("=== %s ===\n%s\n", c.label, strings.TrimRight(res.Stdout, "\r\n"))
		if int64(len(section)) > remaining {
			b.WriteString(truncateUTF8(section, int(remaining)))
			truncated = true
			notes = append(notes, "output exceeded max_bytes; kept the start (end was cut)")
			break
		}
		b.WriteString(section)
		remaining -= int64(len(section))
		if res.Truncated {
			truncated = true
			notes = append(notes, "output exceeded max_bytes; kept the start (end was cut)")
			break
		}
	}

	if succeeded == 0 && firstErr != nil {
		r.recordAudit(req.Host, hostCfg.User, "status", "system", "", 0, false, firstErr, start)
		return ReadResult{}, firstErr
	}

	result := r.finalize(req.Host, "system", b.String(), truncated, notes)
	r.recordAudit(req.Host, hostCfg.User, "status", "system", "", result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) ServiceStatus(ctx context.Context, req ServiceStatusRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, req.User, "service", req.Service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	service, err := policy.ValidateService(hostCfg, req.Service)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "service", req.Service, "", 0, false, err, start)
		return ReadResult{}, err
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, hostCfg.User, "service", service, "", 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	maxBytes := r.Cfg.Defaults.MaxBytes
	cmd := fmt.Sprintf("systemctl status --no-pager --lines=0 -- %s", policy.ShellQuote(service))
	pipeTail := fmt.Sprintf("head -c %d", maxBytes+1)
	// systemctl returns 3 for inactive/dead and 4 for unit not found; both produce readable output.
	return r.runWrapped(ctx, sess, req.Host, hostCfg.User, "service", service, "", cmd, pipeTail, false, func(code int, byteCut bool) bool {
		return code == 3 || code == 4 || (code == 141 && byteCut)
	}, false, nil, start)
}

func (r *Reader) resolveSafePath(ctx context.Context, sess sshclient.Session, hostCfg config.HostConfig, rawPath string) (string, error) {
	cleaned, err := policy.ValidatePath(hostCfg, rawPath)
	if err != nil {
		return "", err
	}
	res, err := sess.Run(ctx, "realpath -e -- "+policy.ShellQuote(cleaned), 4096)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", r.remoteCmdError("realpath", res)
	}
	lastLine := lastNonEmptyLine(res.Stdout)
	resolved, err := policy.ValidateResolvedPath(hostCfg, lastLine)
	if err != nil {
		var pe *policy.PolicyError
		if errors.As(err, &pe) && pe.SymlinkEscape && r.Mode != "mcp" {
			return "", &policy.PolicyError{
				Msg:           "resolved symlink target is outside allowed_paths (hint: run realpath on the allowed folder and update allowed_paths)",
				SymlinkEscape: true,
			}
		}
		return "", err
	}
	return resolved, nil
}

func (r *Reader) runWrapped(
	ctx context.Context,
	sess sshclient.Session,
	hostAlias, user, op, target, pattern, cmd, pipeTail string,
	keepEnd bool,
	allowExit func(code int, byteCut bool) bool,
	truncated bool,
	notes []string,
	start time.Time,
) (ReadResult, error) {
	maxBytes := r.Cfg.Defaults.MaxBytes
	wrapped, err := r.wrapCommand(ctx, cmd, pipeTail)
	if err != nil {
		r.recordAudit(hostAlias, user, op, target, pattern, 0, false, err, start)
		return ReadResult{}, err
	}
	res, err := sess.Run(ctx, wrapped, maxBytes+runByteOverhead)
	if err != nil {
		r.recordAudit(hostAlias, user, op, target, pattern, 0, false, err, start)
		return ReadResult{}, err
	}
	content, byteCut, exitCode, cleanStderr, cmdErr := r.interpretWrappedResult(ctx, op, res, maxBytes, keepEnd, allowExit, &notes)
	if cmdErr != nil {
		r.recordAudit(hostAlias, user, op, target, pattern, 0, false, cmdErr, start)
		return ReadResult{}, cmdErr
	}
	if byteCut {
		truncated = true
	}
	if exitCode != 0 && (allowExit == nil || !allowExit(exitCode, byteCut)) {
		notes = append(notes, fmt.Sprintf("%s exited with code %d; returning partial output", op, exitCode))
	}
	notes = append(notes, filterStderrWarnings(cleanStderr, r.Redactor)...)

	result := r.finalize(hostAlias, target, content, truncated, notes)
	r.recordAudit(hostAlias, user, op, target, pattern, result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) interpretWrappedResult(
	ctx context.Context,
	op string,
	res sshclient.RunResult,
	maxBytes int64,
	keepEnd bool,
	allowExit func(code int, byteCut bool) bool,
	notes *[]string,
) (content string, byteCut bool, exitCode int, cleanStderr string, err error) {
	code, clean, found := parseExitSentinel(res.Stderr)
	if !found {
		if ctx.Err() != nil {
			return "", false, 0, clean, r.timeoutErr(ctx.Err())
		}
		if res.ExitCode == 124 {
			return "", false, 124, clean, r.timeoutErr(errors.New("remote command timed out"))
		}
		msg := strings.TrimSpace(clean)
		if msg == "" {
			return "", false, res.ExitCode, clean, &RemoteError{Msg: fmt.Sprintf("%s failed without exit status (exit %d)", op, res.ExitCode)}
		}
		if r.Redactor != nil {
			msg, _ = r.Redactor.Redact(msg)
		}
		if len(msg) > 256 {
			msg = truncateUTF8(msg, 256)
		}
		return "", false, res.ExitCode, clean, &RemoteError{Msg: fmt.Sprintf("%s failed without exit status (exit %d): %s", op, res.ExitCode, msg)}
	}
	if code == 124 {
		return "", false, 124, clean, r.timeoutErr(errors.New("remote command timed out"))
	}

	content = res.Stdout
	if int64(len(content)) > maxBytes || res.Truncated {
		byteCut = true
		if keepEnd {
			var note string
			content, note = trimStartToMaxBytes(content, maxBytes)
			*notes = append(*notes, note)
		} else {
			content = truncateUTF8(content, int(maxBytes))
			*notes = append(*notes, fmt.Sprintf("output exceeded max_bytes (%d); kept the start (end was cut)", maxBytes))
		}
	}

	allowed := code == 0 || (allowExit != nil && allowExit(code, byteCut))
	if !allowed && content == "" {
		fakeRes := sshclient.RunResult{ExitCode: code, Stderr: clean}
		return "", byteCut, code, clean, r.remoteCmdError(op, fakeRes)
	}
	return content, byteCut, code, clean, nil
}

func trimStartToMaxBytes(s string, maxBytes int64) (string, string) {
	if int64(len(s)) <= maxBytes {
		return s, ""
	}
	trimmed := s[int64(len(s))-maxBytes:]
	if idx := strings.IndexByte(trimmed, '\n'); idx >= 0 && idx < len(trimmed)-1 {
		return trimmed[idx+1:], fmt.Sprintf("output exceeded max_bytes (%d); kept the newest end (start was cut)", maxBytes)
	}
	return tailUTF8(trimmed, int(maxBytes)), fmt.Sprintf("single line exceeded max_bytes (%d); kept the end (start was cut)", maxBytes)
}

func (r *Reader) finalize(hostAlias, target, content string, truncated bool, notes []string) ReadResult {
	redacted := false
	if r.Redactor != nil {
		content, redacted = r.Redactor.Redact(content)
	}
	return ReadResult{
		Host:      hostAlias,
		Target:    target,
		Truncated: truncated,
		Redacted:  redacted,
		Bytes:     len(content),
		Content:   content,
		Notes:     notes,
	}
}

func (r *Reader) recordAudit(host, user, op, target, pattern string, bytes int, truncated bool, err error, start time.Time) {
	if r.Audit == nil {
		return
	}
	mode := r.Mode
	if mode == "" {
		mode = "cli"
	}
	if pattern != "" && r.Redactor != nil {
		pattern, _ = r.Redactor.Redact(pattern)
	}
	entry := audit.Entry{
		Mode:       mode,
		Host:       host,
		User:       user,
		Op:         op,
		Target:     target,
		Pattern:    pattern,
		Bytes:      bytes,
		Truncated:  truncated,
		OK:         err == nil,
		DurationMS: time.Since(start).Milliseconds(),
	}
	if err != nil {
		msg := err.Error()
		if r.Redactor != nil {
			msg, _ = r.Redactor.Redact(msg)
		}
		entry.Error = msg
	}
	if logErr := r.Audit.Log(entry); logErr != nil {
		_, _ = fmt.Fprintf(os.Stderr, "rlog: audit log write failed: %v\n", logErr)
	}
}

func (r *Reader) remoteCmdError(op string, res sshclient.RunResult) error {
	msg := strings.TrimSpace(res.Stderr)
	if msg == "" {
		return &RemoteError{Msg: fmt.Sprintf("%s failed with exit code %d", op, res.ExitCode)}
	}
	if r.Redactor != nil {
		msg, _ = r.Redactor.Redact(msg)
	}
	if len(msg) > 256 {
		msg = truncateUTF8(msg, 256)
	}
	return &RemoteError{Msg: fmt.Sprintf("%s failed (exit %d): %s", op, res.ExitCode, msg)}
}

func isGrepMatchLine(line string) bool {
	i := 0
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	return i > 0 && i < len(line) && line[i] == ':'
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(line) != "" {
			return line
		}
	}
	return ""
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func tailUTF8(s string, maxBytes int) string {
	if len(s) > maxBytes {
		s = s[len(s)-maxBytes:]
	}
	i := 0
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}
