package reader

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"sort"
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
)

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
	Name         string   `json:"name"`
	User         string   `json:"user,omitempty"`
	AllowedUsers []string `json:"allowed_users,omitempty"`
	AllowedPaths []string `json:"allowed_paths"`
	AllowedUnits []string `json:"allowed_units,omitempty"`
}

type ReadResult struct {
	Host      string `json:"host"`
	Target    string `json:"target"`
	Truncated bool   `json:"truncated"`
	Redacted  bool   `json:"redacted"`
	Bytes     int    `json:"bytes"`
	Content   string `json:"content"`
}

type ListRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Dir   string `json:"dir,omitempty" jsonschema:"Remote directory inside allowed_paths (defaults to first allowed path)"`
	Glob  string `json:"glob,omitempty" jsonschema:"Optional filename glob filter (e.g. *.log)"`
	Limit int    `json:"limit,omitempty" jsonschema:"Maximum number of entries to return (default 100)"`
}

type TailRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path  string `json:"path" jsonschema:"Absolute remote log file path"`
	Lines int    `json:"lines,omitempty" jsonschema:"Number of trailing lines (default 100)"`
}

type HeadRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path  string `json:"path" jsonschema:"Absolute remote log file path"`
	Lines int    `json:"lines,omitempty" jsonschema:"Number of leading lines (default 100)"`
}

type ReadRequest struct {
	Host  string `json:"host" jsonschema:"Configured host alias"`
	User  string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path  string `json:"path" jsonschema:"Absolute remote log file path"`
	Start int    `json:"start" jsonschema:"1-indexed start line number"`
	End   int    `json:"end,omitempty" jsonschema:"Optional 1-indexed inclusive end line number"`
}

type GrepRequest struct {
	Host         string `json:"host" jsonschema:"Configured host alias"`
	User         string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Path         string `json:"path" jsonschema:"Absolute remote log file or directory path (.gz uses zgrep)"`
	Pattern      string `json:"pattern" jsonschema:"Search pattern"`
	Glob         string `json:"glob,omitempty" jsonschema:"Filename glob filter when searching a directory (e.g. app_*.log*)"`
	Latest       bool   `json:"latest,omitempty" jsonschema:"Return the last matches in each file instead of the first"`
	MaxFiles     int    `json:"max_files,omitempty" jsonschema:"Maximum newest files to search in a directory (default 10)"`
	IgnoreCase   bool   `json:"ignore_case,omitempty" jsonschema:"Case-insensitive match"`
	FixedStrings bool   `json:"fixed_strings,omitempty" jsonschema:"Treat pattern as literal text"`
	Context      int    `json:"context,omitempty" jsonschema:"Context lines around each match (max 5)"`
	MaxMatches   int    `json:"max_matches,omitempty" jsonschema:"Maximum matching lines across the whole search (default 50)"`
}

type JournalRequest struct {
	Host     string `json:"host" jsonschema:"Configured host alias"`
	User     string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Unit     string `json:"unit" jsonschema:"Allowlisted systemd unit name"`
	Lines    int    `json:"lines,omitempty" jsonschema:"Number of journal entries (default 100)"`
	Since    string `json:"since,omitempty" jsonschema:"Optional journalctl --since expression"`
	Priority string `json:"priority,omitempty" jsonschema:"Optional priority level (emerg..debug or 0..7)"`
}

type StatusRequest struct {
	Host string `json:"host" jsonschema:"Configured host alias"`
	User string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
}

type ServiceStatusRequest struct {
	Host string `json:"host" jsonschema:"Configured host alias"`
	User string `json:"user,omitempty" jsonschema:"Optional allowlisted SSH user override"`
	Unit string `json:"unit" jsonschema:"Allowlisted systemd unit name"`
}

type Reader struct {
	Cfg             *config.Config
	Runner          sshclient.Runner
	Redactor        *redact.Redactor
	Audit           *audit.Logger
	Mode            string // "cli" or "mcp"
	TimeoutOverride time.Duration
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
		out = append(out, HostInfo{
			Name:         name,
			User:         h.User,
			AllowedUsers: append([]string(nil), h.AllowedUsers...),
			AllowedPaths: append([]string(nil), h.AllowedPaths...),
			AllowedUnits: append([]string(nil), h.AllowedUnits...),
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

func (r *Reader) List(ctx context.Context, req ListRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "ls", req.Dir, 0, false, err, start)
		return ReadResult{}, err
	}
	dir := req.Dir
	if dir == "" {
		dir = hostCfg.AllowedPaths[0]
	}
	if err = policy.ValidateGlob(req.Glob); err != nil {
		r.recordAudit(req.Host, "ls", dir, 0, false, err, start)
		return ReadResult{}, err
	}
	limit := policy.ClampInt(req.Limit, defaultListLimit, maxListLimit)

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "ls", dir, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, dir)
	if err != nil {
		r.recordAudit(req.Host, "ls", dir, 0, false, err, start)
		return ReadResult{}, err
	}

	cmd := fmt.Sprintf("ls -1 -- %s", policy.ShellQuote(resolved))
	res, err := sess.Run(ctx, cmd, r.Cfg.Defaults.MaxBytes)
	if err != nil {
		r.recordAudit(req.Host, "ls", resolved, 0, false, err, start)
		return ReadResult{}, err
	}
	if res.ExitCode != 0 {
		err = r.remoteCmdError("ls", res)
		r.recordAudit(req.Host, "ls", resolved, 0, false, err, start)
		return ReadResult{}, err
	}

	content := filterListOutput(res.Stdout, req.Glob, limit)
	result := r.finalize(req.Host, resolved, content, res.Truncated)
	r.recordAudit(req.Host, "ls", resolved, result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) Tail(ctx context.Context, req TailRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "tail", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	lines := policy.ClampInt(req.Lines, defaultLines, r.Cfg.Defaults.MaxLines)

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "tail", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, "tail", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}

	cmd := fmt.Sprintf("tail -n %d -- %s", lines, policy.ShellQuote(resolved))
	return r.runRead(ctx, sess, req.Host, "tail", resolved, cmd, nil, false, start)
}

func (r *Reader) Head(ctx context.Context, req HeadRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "head", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	lines := policy.ClampInt(req.Lines, defaultLines, r.Cfg.Defaults.MaxLines)

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "head", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, "head", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}

	cmd := fmt.Sprintf("head -n %d -- %s", lines, policy.ShellQuote(resolved))
	return r.runRead(ctx, sess, req.Host, "head", resolved, cmd, nil, false, start)
}

func (r *Reader) Read(ctx context.Context, req ReadRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "read", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	if req.Start < 1 {
		err = &policy.PolicyError{Msg: "start line must be >= 1"}
		r.recordAudit(req.Host, "read", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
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
		r.recordAudit(req.Host, "read", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	if end-req.Start >= r.Cfg.Defaults.MaxLines {
		end = req.Start + r.Cfg.Defaults.MaxLines - 1
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "read", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, "read", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}

	// `;Nq` makes sed stop immediately after printing line `end` instead of
	// scanning the rest of a multi-GB log file to EOF.
	cmd := fmt.Sprintf("sed -n '%d,%dp;%dq' -- %s", req.Start, end, end, policy.ShellQuote(resolved))
	return r.runRead(ctx, sess, req.Host, "read", resolved, cmd, nil, false, start)
}

func buildGrepCmd(resolved, pattern string, ignoreCase, fixedStrings bool, ctxLines, maxMatches int, latest bool) string {
	bin := "grep"
	if strings.HasSuffix(strings.ToLower(resolved), ".gz") {
		bin = "zgrep"
	}
	args := []string{bin, "-n"}
	if !latest {
		args = append(args, fmt.Sprintf("-m %d", maxMatches))
	}
	if ignoreCase {
		args = append(args, "-i")
	}
	if fixedStrings {
		args = append(args, "-F")
	}
	if ctxLines > 0 {
		args = append(args, fmt.Sprintf("-C %d", ctxLines))
	}
	args = append(args, "--", policy.ShellQuote(pattern), policy.ShellQuote(resolved))
	cmd := strings.Join(args, " ")
	if latest {
		return fmt.Sprintf("%s | tail -n %d", cmd, maxMatches)
	}
	return cmd
}

func (r *Reader) Grep(ctx context.Context, req GrepRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "grep", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	if err = policy.ValidatePattern(req.Pattern); err != nil {
		r.recordAudit(req.Host, "grep", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	if err = policy.ValidateGlob(req.Glob); err != nil {
		r.recordAudit(req.Host, "grep", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	maxMatches := policy.ClampInt(req.MaxMatches, defaultGrepMatches, maxGrepMatches)
	maxFiles := policy.ClampInt(req.MaxFiles, defaultGrepMaxFiles, maxGrepMaxFiles)
	ctxLines := req.Context
	if ctxLines < 0 {
		ctxLines = 0
	}
	if ctxLines > maxGrepContext {
		ctxLines = maxGrepContext
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "grep", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	resolved, err := r.resolveSafePath(ctx, sess, hostCfg, req.Path)
	if err != nil {
		r.recordAudit(req.Host, "grep", req.Path, 0, false, err, start)
		return ReadResult{}, err
	}

	dirCheck, dirErr := sess.Run(ctx, "test -d "+policy.ShellQuote(resolved), 1024)
	if dirErr != nil {
		r.recordAudit(req.Host, "grep", resolved, 0, false, dirErr, start)
		return ReadResult{}, dirErr
	}
	if dirCheck.ExitCode == 0 {
		return r.grepDir(ctx, sess, hostCfg, req, resolved, ctxLines, maxMatches, maxFiles, start)
	}

	cmd := buildGrepCmd(resolved, req.Pattern, req.IgnoreCase, req.FixedStrings, ctxLines, maxMatches, req.Latest)
	if req.Latest {
		res, runErr := sess.Run(ctx, cmd, r.Cfg.Defaults.MaxBytes)
		if runErr != nil {
			r.recordAudit(req.Host, "grep", resolved, 0, false, runErr, start)
			return ReadResult{}, runErr
		}
		if res.Stdout == "" && strings.TrimSpace(res.Stderr) != "" {
			err = r.remoteCmdError("grep", res)
			r.recordAudit(req.Host, "grep", resolved, 0, false, err, start)
			return ReadResult{}, err
		}
		result := r.finalize(req.Host, resolved, res.Stdout, res.Truncated)
		r.recordAudit(req.Host, "grep", resolved, result.Bytes, result.Truncated, nil, start)
		return result, nil
	}
	// grep/zgrep returns exit code 1 when zero lines match (not an error).
	return r.runRead(ctx, sess, req.Host, "grep", resolved, cmd, func(code int) bool { return code == 1 }, true, start)
}

func (r *Reader) grepDir(
	ctx context.Context,
	sess sshclient.Session,
	hostCfg config.HostConfig,
	req GrepRequest,
	dir string,
	ctxLines, maxMatches, maxFiles int,
	start time.Time,
) (ReadResult, error) {
	listRes, err := sess.Run(ctx, "ls -1t -p -- "+policy.ShellQuote(dir), r.Cfg.Defaults.MaxBytes)
	if err != nil {
		r.recordAudit(req.Host, "grep", dir, 0, false, err, start)
		return ReadResult{}, err
	}
	if listRes.ExitCode != 0 {
		err = r.remoteCmdError("ls", listRes)
		r.recordAudit(req.Host, "grep", dir, 0, false, err, start)
		return ReadResult{}, err
	}
	if listRes.Truncated {
		err = &RemoteError{Msg: "directory listing exceeded max_bytes; narrow the directory or pass --glob"}
		r.recordAudit(req.Host, "grep", dir, 0, true, err, start)
		return ReadResult{}, err
	}

	var matchedFiles []string
	for _, line := range strings.Split(listRes.Stdout, "\n") {
		name := strings.TrimRight(line, "\r")
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		if req.Glob != "" {
			ok, matchErr := path.Match(req.Glob, name)
			if matchErr != nil || !ok {
				continue
			}
		}
		matchedFiles = append(matchedFiles, name)
	}

	totalMatched := len(matchedFiles)
	if totalMatched > maxFiles {
		matchedFiles = matchedFiles[:maxFiles]
	}

	var b strings.Builder
	remainingBytes := r.Cfg.Defaults.MaxBytes
	remainingMatches := maxMatches
	truncated := false
	var firstErr error
	wroteOutput := false

	if totalMatched > maxFiles {
		note := fmt.Sprintf("[rlog: searched newest %d of %d matching files]\n", maxFiles, totalMatched)
		if int64(len(note)) < remainingBytes {
			b.WriteString(note)
			remainingBytes -= int64(len(note))
		}
	}

	for _, name := range matchedFiles {
		if remainingMatches <= 0 || remainingBytes <= 0 {
			if remainingBytes <= 0 {
				truncated = true
			}
			break
		}
		candidate := path.Join(dir, name)
		realFile, rpErr := r.resolveSafePath(ctx, sess, hostCfg, candidate)
		if rpErr != nil {
			continue
		}
		fileCheck, fcErr := sess.Run(ctx, "test -f "+policy.ShellQuote(realFile), 1024)
		if fcErr != nil || fileCheck.ExitCode != 0 {
			continue
		}

		cmd := buildGrepCmd(realFile, req.Pattern, req.IgnoreCase, req.FixedStrings, ctxLines, remainingMatches, req.Latest)
		res, runErr := sess.Run(ctx, cmd, remainingBytes)
		if runErr != nil {
			r.recordAudit(req.Host, "grep", dir, 0, false, runErr, start)
			return ReadResult{}, runErr
		}
		if req.Latest {
			if res.Stdout == "" && strings.TrimSpace(res.Stderr) != "" {
				if firstErr == nil {
					firstErr = r.remoteCmdError("grep", res)
				}
				continue
			}
		} else if res.ExitCode != 0 && res.ExitCode != 1 {
			if firstErr == nil {
				firstErr = r.remoteCmdError("grep", res)
			}
			continue
		}
		if res.Stdout != "" {
			for _, line := range strings.Split(strings.TrimSuffix(res.Stdout, "\n"), "\n") {
				if remainingMatches <= 0 || remainingBytes <= 0 {
					if remainingBytes <= 0 {
						truncated = true
					}
					break
				}
				prefixed := name + ":" + line + "\n"
				if int64(len(prefixed)) > remainingBytes {
					b.WriteString(truncateUTF8(prefixed, int(remainingBytes)))
					remainingBytes = 0
					truncated = true
					wroteOutput = true
					break
				}
				b.WriteString(prefixed)
				remainingBytes -= int64(len(prefixed))
				wroteOutput = true
				if ctxLines == 0 || isGrepMatchLine(line) {
					remainingMatches--
				}
			}
		}
		if res.Truncated {
			truncated = true
			break
		}
	}

	if !wroteOutput && firstErr != nil {
		r.recordAudit(req.Host, "grep", dir, 0, false, firstErr, start)
		return ReadResult{}, firstErr
	}

	result := r.finalize(req.Host, dir, b.String(), truncated)
	r.recordAudit(req.Host, "grep", dir, result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) Journal(ctx context.Context, req JournalRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "journal", req.Unit, 0, false, err, start)
		return ReadResult{}, err
	}
	unit, err := policy.ValidateUnit(hostCfg, req.Unit)
	if err != nil {
		r.recordAudit(req.Host, "journal", req.Unit, 0, false, err, start)
		return ReadResult{}, err
	}
	if err = policy.ValidateSince(req.Since); err != nil {
		r.recordAudit(req.Host, "journal", unit, 0, false, err, start)
		return ReadResult{}, err
	}
	if err = policy.ValidatePriority(req.Priority); err != nil {
		r.recordAudit(req.Host, "journal", unit, 0, false, err, start)
		return ReadResult{}, err
	}
	lines := policy.ClampInt(req.Lines, defaultLines, r.Cfg.Defaults.MaxLines)

	args := []string{"journalctl", "--no-pager", "-u", policy.ShellQuote(unit), fmt.Sprintf("-n %d", lines)}
	if req.Since != "" {
		args = append(args, "--since="+policy.ShellQuote(req.Since))
	}
	if req.Priority != "" {
		args = append(args, "--priority="+policy.ShellQuote(req.Priority))
	}
	cmd := strings.Join(args, " ")

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "journal", unit, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	return r.runRead(ctx, sess, req.Host, "journal", unit, cmd, nil, false, start)
}

// Status runs three strictly fixed, read-only health commands (no user-supplied args)
// separately over one SSH session so ForceCommand wrappers can allowlist each exact literal.
func (r *Reader) Status(ctx context.Context, req StatusRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "status", "system", 0, false, err, start)
		return ReadResult{}, err
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "status", "system", 0, false, err, start)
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
	remaining := r.Cfg.Defaults.MaxBytes
	truncated := false

	for _, c := range checks {
		if remaining <= 0 {
			truncated = true
			break
		}
		res, runErr := sess.Run(ctx, c.cmd, remaining)
		if runErr != nil {
			r.recordAudit(req.Host, "status", "system", 0, false, runErr, start)
			return ReadResult{}, runErr
		}
		if res.ExitCode != 0 {
			runErr = r.remoteCmdError(c.label, res)
			r.recordAudit(req.Host, "status", "system", 0, false, runErr, start)
			return ReadResult{}, runErr
		}
		section := fmt.Sprintf("=== %s ===\n%s\n", c.label, strings.TrimRight(res.Stdout, "\r\n"))
		if int64(len(section)) > remaining {
			b.WriteString(truncateUTF8(section, int(remaining)))
			truncated = true
			break
		}
		b.WriteString(section)
		remaining -= int64(len(section))
		if res.Truncated {
			truncated = true
			break
		}
	}

	result := r.finalize(req.Host, "system", b.String(), truncated)
	r.recordAudit(req.Host, "status", "system", result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) ServiceStatus(ctx context.Context, req ServiceStatusRequest) (ReadResult, error) {
	start := time.Now()
	hostCfg, err := r.resolveHost(req.Host, req.User)
	if err != nil {
		r.recordAudit(req.Host, "service", req.Unit, 0, false, err, start)
		return ReadResult{}, err
	}
	unit, err := policy.ValidateUnit(hostCfg, req.Unit)
	if err != nil {
		r.recordAudit(req.Host, "service", req.Unit, 0, false, err, start)
		return ReadResult{}, err
	}

	ctx, cancel := r.withTimeout(ctx)
	defer cancel()

	sess, err := r.openSession(ctx, hostCfg)
	if err != nil {
		r.recordAudit(req.Host, "service", unit, 0, false, err, start)
		return ReadResult{}, err
	}
	defer func() { _ = sess.Close() }()

	cmd := fmt.Sprintf("systemctl status --no-pager --lines=0 -- %s", policy.ShellQuote(unit))
	// systemctl returns 3 for inactive/dead and 4 for unit not found; both produce readable output.
	return r.runRead(ctx, sess, req.Host, "service", unit, cmd, func(code int) bool {
		return code == 3 || code == 4
	}, false, start)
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
	resolved, err := policy.ValidateResolvedPath(hostCfg, res.Stdout)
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

func (r *Reader) runRead(
	ctx context.Context,
	sess sshclient.Session,
	hostAlias, op, target, cmd string,
	allowExit func(int) bool,
	clearOnNonZero bool,
	start time.Time,
) (ReadResult, error) {
	res, err := sess.Run(ctx, cmd, r.Cfg.Defaults.MaxBytes)
	if err != nil {
		r.recordAudit(hostAlias, op, target, 0, false, err, start)
		return ReadResult{}, err
	}
	if res.ExitCode != 0 && (allowExit == nil || !allowExit(res.ExitCode)) {
		err = r.remoteCmdError(op, res)
		r.recordAudit(hostAlias, op, target, 0, false, err, start)
		return ReadResult{}, err
	}
	stdout := res.Stdout
	if clearOnNonZero && res.ExitCode != 0 {
		stdout = ""
	}
	if !clearOnNonZero && res.ExitCode != 0 && stdout == "" && res.Stderr != "" {
		stdout = res.Stderr
	}
	result := r.finalize(hostAlias, target, stdout, res.Truncated)
	r.recordAudit(hostAlias, op, target, result.Bytes, result.Truncated, nil, start)
	return result, nil
}

func (r *Reader) finalize(hostAlias, target, content string, truncated bool) ReadResult {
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
	}
}

func (r *Reader) withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := r.Cfg.Defaults.CmdTimeout
	if r.TimeoutOverride > 0 && r.TimeoutOverride < timeout {
		timeout = r.TimeoutOverride
	}
	return context.WithTimeout(ctx, timeout)
}

func (r *Reader) recordAudit(host, op, target string, bytes int, truncated bool, err error, start time.Time) {
	if r.Audit == nil {
		return
	}
	mode := r.Mode
	if mode == "" {
		mode = "cli"
	}
	entry := audit.Entry{
		Mode:       mode,
		Host:       host,
		Op:         op,
		Target:     target,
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
		fmt.Fprintf(os.Stderr, "rlog: audit log write failed: %v\n", logErr)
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

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}

func filterListOutput(stdout, glob string, limit int) string {
	lines := strings.Split(stdout, "\n")
	var out []string
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if glob != "" {
			matched, err := path.Match(glob, path.Base(line))
			if err != nil || !matched {
				continue
			}
		}
		out = append(out, line)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}
