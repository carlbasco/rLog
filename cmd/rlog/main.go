package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"

	"rlog/internal/audit"
	"rlog/internal/config"
	mcpserver "rlog/internal/mcp"
	"rlog/internal/policy"
	"rlog/internal/reader"
	"rlog/internal/redact"
	"rlog/internal/setup"
	"rlog/internal/sshclient"
	"rlog/internal/vault"
)

const (
	exitOK     = 0
	exitError  = 1
	exitPolicy = 2
)

var (
	version      = "dev"
	ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)
)

type flagError struct {
	err error
}

func (e flagError) Error() string { return e.err.Error() }
func (e flagError) Unwrap() error { return e.err }

func isFlagError(err error) bool {
	var fe flagError
	return errors.As(err, &fe)
}

func wrapArgs(fn cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := fn(cmd, args); err != nil {
			return flagError{err: err}
		}
		return nil
	}
}

type globalOpts struct {
	configPath string
	user       string
	jsonOut    bool
	timeout    time.Duration
}

type addOpts struct {
	name           string
	host           string
	port           int
	portSet        bool
	user           string
	paths          []string
	pathsSet       bool
	services       []string
	servicesSet    bool
	auth           string
	authSet        bool
	keyPath        string
	fingerprint    string
	fingerprintSet bool
}

type addIO struct {
	in             *bufio.Reader
	out            io.Writer
	errOut         io.Writer
	requireTTY     func(reason string) error
	promptPassword func(label string) (string, error)
}

func defaultAddIO() addIO {
	return addIO{
		in:             bufio.NewReader(os.Stdin),
		out:            os.Stdout,
		errOut:         os.Stderr,
		requireTTY:     requireTTY,
		promptPassword: promptPassword,
	}
}

func main() {
	os.Exit(run())
}

func run() int {
	var opts globalOpts

	mcpserver.SetVersion(version)

	root := &cobra.Command{
		Use:           "rlog",
		Short:         "Read-only remote log inspection CLI and MCP server over SSH",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return flagError{err: err}
	})
	root.PersistentFlags().StringVar(&opts.configPath, "config", "", "Path to YAML config file (overrides RLOG_CONFIG)")
	root.PersistentFlags().StringVarP(&opts.user, "user", "u", "", "Optional allowlisted SSH user override")
	root.PersistentFlags().BoolVar(&opts.jsonOut, "json", false, "Emit structured JSON to stdout")
	root.PersistentFlags().DurationVar(&opts.timeout, "timeout", 0, "Override command timeout (capped at config max)")

	loadReader := func(mode string) (*reader.Reader, error) {
		if opts.timeout < 0 {
			return nil, &config.ConfigError{Msg: "timeout cannot be negative"}
		}
		cfg, err := config.Load(opts.configPath)
		if err != nil {
			return nil, err
		}
		red, err := redact.NewWithSources(cfg.Defaults.RedactEnabled(), cfg.RedactPatternSources())
		if err != nil {
			return nil, &config.ConfigError{Msg: "invalid redaction configuration", Err: err}
		}
		dispatcher := sshclient.NewDispatcher(cfg.Defaults.ConnectTimeout, vault.KeyringStore{})
		if mode == "mcp" {
			dispatcher.Native.RejectFailedPasswords = true
		}
		return &reader.Reader{
			Cfg:             cfg,
			Runner:          dispatcher,
			Redactor:        red,
			Audit:           audit.New(cfg.Defaults.AuditLog),
			Mode:            mode,
			TimeoutOverride: opts.timeout,
		}, nil
	}

	var ao addOpts
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "Add or update a server (stores password in OS vault by default, or use --auth ssh / --key)",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			ao.user = opts.user
			ao.portSet = cmd.Flags().Changed("port")
			ao.pathsSet = cmd.Flags().Changed("path")
			ao.servicesSet = cmd.Flags().Changed("service")
			ao.authSet = cmd.Flags().Changed("auth")
			ao.fingerprintSet = cmd.Flags().Changed("fingerprint")
			for _, p := range ao.paths {
				if err := checkGitBashPath(p); err != nil {
					return err
				}
			}
			return runAddServer(cmd.Context(), opts.configPath, ao, vault.KeyringStore{}, defaultAddIO())
		},
	}
	addCmd.Flags().StringVar(&ao.name, "name", "", "Host alias in config.yaml")
	addCmd.Flags().StringVar(&ao.host, "host", "", "Server hostname or IP address")
	addCmd.Flags().IntVar(&ao.port, "port", config.DefaultPort, "SSH port")
	addCmd.Flags().StringArrayVar(&ao.paths, "path", nil, "Allowed remote log directory (repeatable; replaces existing list on update)")
	addCmd.Flags().StringArrayVar(&ao.services, "service", nil, "Allowed systemd service name (repeatable; replaces existing list on update)")
	addCmd.Flags().StringVar(&ao.auth, "auth", "vault", "Authentication method: vault (default) or ssh")
	addCmd.Flags().StringVar(&ao.keyPath, "key", "", "Path to an existing OpenSSH private key file")
	addCmd.Flags().StringVar(&ao.fingerprint, "fingerprint", "", "Expected server SSH host key fingerprint (SHA256:...)")
	root.AddCommand(addCmd)

	var removeForce bool
	removeCmd := &cobra.Command{
		Use:   "remove <host>",
		Short: "Remove a host, deleting its server key (if managed by rLog in OS vault), OS vault entry, and config entry",
		Args:  wrapArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRemoveServer(cmd.Context(), opts.configPath, args[0], removeForce, vault.KeyringStore{}, defaultAddIO())
		},
	}
	removeCmd.Flags().BoolVar(&removeForce, "force", false, "Remove local config and vault entries even if the server cannot be reached")
	root.AddCommand(removeCmd)

	root.AddCommand(&cobra.Command{
		Use:   "config",
		Short: "Show the resolved config.yaml path",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(_ *cobra.Command, _ []string) error {
			cfgPath, err := config.ResolvePath(opts.configPath)
			if err != nil {
				return err
			}
			_, statErr := os.Stat(cfgPath)
			exists := statErr == nil
			if opts.jsonOut {
				return writeJSON(map[string]any{"path": cfgPath, "exists": exists})
			}
			if exists {
				fmt.Println(cfgPath)
			} else {
				fmt.Printf("%s (not created yet — run \"rlog add\")\n", cfgPath)
			}
			return nil
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "hosts",
		Short: "List configured allowlisted hosts, users, paths, and systemd services",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(_ *cobra.Command, _ []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			hosts := r.Hosts()
			if opts.jsonOut {
				return writeJSON(hosts)
			}
			if len(hosts) == 0 {
				fmt.Println("No hosts configured yet. Run \"rlog add\" to add a server.")
				return nil
			}
			for _, h := range hosts {
				fmt.Printf("%s\n", h.Name)
				if h.User != "" {
					fmt.Printf("  user:  %s\n", h.User)
				}
				if len(h.AllowedUsers) > 0 {
					fmt.Printf("  users: %s\n", strings.Join(h.AllowedUsers, ", "))
				}
				fmt.Printf("  paths: %s\n", strings.Join(h.AllowedPaths, ", "))
				if len(h.AllowedServices) > 0 {
					fmt.Printf("  services: %s\n", strings.Join(h.AllowedServices, ", "))
				}
				if h.Note != "" {
					fmt.Printf("  note:  %s\n", h.Note)
				}
			}
			return nil
		},
	})

	var lsGlob string
	var lsLimit int
	lsCmd := &cobra.Command{
		Use:   "ls <host> [dir]",
		Short: "List files in an allowlisted remote log directory (newest first)",
		Args:  wrapArgs(cobra.RangeArgs(1, 2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := ""
			if len(args) == 2 {
				dir = args[1]
				if err := checkGitBashPath(dir); err != nil {
					return err
				}
			}
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.List(cmd.Context(), reader.ListRequest{
				Host:  args[0],
				User:  opts.user,
				Dir:   dir,
				Glob:  lsGlob,
				Limit: lsLimit,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	}
	lsCmd.Flags().StringVar(&lsGlob, "glob", "", "Filter filenames by glob pattern (e.g. *.log)")
	lsCmd.Flags().IntVar(&lsLimit, "limit", 100, "Maximum entries to return (max 1000)")
	root.AddCommand(lsCmd)

	var tailLines int
	tailCmd := &cobra.Command{
		Use:   "tail <host> <path>",
		Short: "Read the last N lines of a remote log file (.gz supported)",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkGitBashPath(args[1]); err != nil {
				return err
			}
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Tail(cmd.Context(), reader.TailRequest{
				Host:  args[0],
				User:  opts.user,
				Path:  args[1],
				Lines: tailLines,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	}
	tailCmd.Flags().IntVarP(&tailLines, "lines", "n", 100, "Number of lines to read")
	root.AddCommand(tailCmd)

	var headLines int
	headCmd := &cobra.Command{
		Use:   "head <host> <path>",
		Short: "Read the first N lines of a remote log file (.gz supported)",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkGitBashPath(args[1]); err != nil {
				return err
			}
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Head(cmd.Context(), reader.HeadRequest{
				Host:  args[0],
				User:  opts.user,
				Path:  args[1],
				Lines: headLines,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	}
	headCmd.Flags().IntVarP(&headLines, "lines", "n", 100, "Number of lines to read")
	root.AddCommand(headCmd)

	var readStart, readEnd int
	readCmd := &cobra.Command{
		Use:   "read <host> <path>",
		Short: "Read a 1-indexed line range from a remote log file (.gz supported)",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkGitBashPath(args[1]); err != nil {
				return err
			}
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Read(cmd.Context(), reader.ReadRequest{
				Host:  args[0],
				User:  opts.user,
				Path:  args[1],
				Start: readStart,
				End:   readEnd,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	}
	readCmd.Flags().IntVar(&readStart, "start", 1, "1-indexed start line")
	readCmd.Flags().IntVar(&readEnd, "end", 0, "Optional 1-indexed inclusive end line")
	root.AddCommand(readCmd)

	var grepIgnoreCase, grepFixed, grepLatest bool
	var grepContext, grepMaxMatches, grepMaxFiles int
	var grepGlob string
	grepCmd := &cobra.Command{
		Use:   "grep <host> <path> <pattern>",
		Short: "Search a remote log file or directory (non-recursive; .gz uses zgrep)",
		Long:  "Search a remote log file or directory (non-recursive; .gz uses zgrep).\nExtended regex. \\d is not supported, use [0-9]. For text with symbols such as foo(bar), use --fixed-strings.",
		Args:  wrapArgs(cobra.ExactArgs(3)),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := checkGitBashPath(args[1]); err != nil {
				return err
			}
			if err := checkGitBashPattern(args[2]); err != nil {
				return err
			}
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Grep(cmd.Context(), reader.GrepRequest{
				Host:         args[0],
				User:         opts.user,
				Path:         args[1],
				Pattern:      args[2],
				Glob:         grepGlob,
				Latest:       grepLatest,
				MaxFiles:     grepMaxFiles,
				IgnoreCase:   grepIgnoreCase,
				FixedStrings: grepFixed,
				Context:      grepContext,
				MaxMatches:   grepMaxMatches,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	}
	grepCmd.Flags().StringVar(&grepGlob, "glob", "", "Filter filenames by glob when searching a directory")
	grepCmd.Flags().BoolVar(&grepLatest, "latest", false, "Return the last matches in each file instead of the first")
	grepCmd.Flags().IntVar(&grepMaxFiles, "max-files", 10, "Maximum newest files to search in a directory (max 50)")
	grepCmd.Flags().BoolVarP(&grepIgnoreCase, "ignore-case", "i", false, "Case-insensitive match")
	grepCmd.Flags().BoolVarP(&grepFixed, "fixed-strings", "F", false, "Treat pattern as literal text")
	grepCmd.Flags().IntVarP(&grepContext, "context", "C", 0, "Context lines around each match (max 5)")
	grepCmd.Flags().IntVarP(&grepMaxMatches, "max-matches", "m", 50, "Maximum matching lines across the whole search (max 500)")
	root.AddCommand(grepCmd)

	var journalLines int
	var journalSince, journalPriority string
	journalCmd := &cobra.Command{
		Use:   "journal <host> <service>",
		Short: "Read journalctl output for an allowlisted systemd service",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Journal(cmd.Context(), reader.JournalRequest{
				Host:     args[0],
				User:     opts.user,
				Service:  args[1],
				Lines:    journalLines,
				Since:    journalSince,
				Priority: journalPriority,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	}
	journalCmd.Flags().IntVarP(&journalLines, "lines", "n", 100, "Number of journal entries")
	journalCmd.Flags().StringVar(&journalSince, "since", "", "journalctl --since expression (e.g. \"1 hour ago\")")
	journalCmd.Flags().StringVar(&journalPriority, "priority", "", "Priority level (emerg..debug, error/warn accepted, or 0..7)")
	root.AddCommand(journalCmd)

	root.AddCommand(&cobra.Command{
		Use:   "status <host>",
		Short: "Read basic server health (uptime, local disk usage, memory)",
		Args:  wrapArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Status(cmd.Context(), reader.StatusRequest{
				Host: args[0],
				User: opts.user,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "service <host> <service>",
		Short: "Read systemctl status for an allowlisted systemd service",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.ServiceStatus(cmd.Context(), reader.ServiceStatusRequest{
				Host:    args[0],
				User:    opts.user,
				Service: args[1],
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut)
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "mcp",
		Short: "Start the MCP server over stdio",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			r, err := loadReader("mcp")
			if err != nil {
				return err
			}
			return mcpserver.RunStdio(cmd.Context(), r)
		},
	})

	if err := root.ExecuteContext(context.Background()); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		if config.IsConfigError(err) || policy.IsPolicyError(err) || isFlagError(err) {
			return exitPolicy
		}
		return exitError
	}
	return exitOK
}

func isWindowsDrivePath(s string) bool {
	if len(s) < 3 {
		return false
	}
	c := s[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && s[1] == ':' && (s[2] == '/' || s[2] == '\\')
}

func checkGitBashPath(p string) error {
	if runtime.GOOS == "windows" && isWindowsDrivePath(p) {
		return &config.ConfigError{Msg: fmt.Sprintf("remote path %q looks converted by Git Bash; use PowerShell or prefix with MSYS_NO_PATHCONV=1", p)}
	}
	return nil
}

func checkGitBashPattern(pattern string) error {
	if runtime.GOOS == "windows" && os.Getenv("MSYSTEM") != "" && isWindowsDrivePath(pattern) {
		return &config.ConfigError{Msg: fmt.Sprintf("search pattern %q looks converted by Git Bash; use PowerShell or prefix with MSYS_NO_PATHCONV=1", pattern)}
	}
	return nil
}

func requireTTY(reason string) error {
	// #nosec G115 -- stdin fd fits in int on supported platforms.
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		msg := fmt.Sprintf("interactive terminal required to %s", reason)
		if runtime.GOOS == "windows" {
			msg += " (use PowerShell or Windows Terminal instead of Git Bash)"
		}
		return &config.ConfigError{Msg: msg}
	}
	return nil
}

func isBroadPath(resolved, remoteHome string) bool {
	cleaned := path.Clean(resolved)
	if remoteHome != "" && cleaned == path.Clean(remoteHome) {
		return true
	}
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" {
		return true
	}
	return !strings.Contains(trimmed, "/")
}

func loadTimeouts(cfgPath string) setup.Timeouts {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return setup.Timeouts{
			Connect: config.DefaultConnectTimeout,
			Cmd:     config.DefaultCmdTimeout,
		}
	}
	return setup.Timeouts{
		Connect: cfg.Defaults.ConnectTimeout,
		Cmd:     cfg.Defaults.CmdTimeout,
	}
}

func diagnoseSSHLoginErr(err error) string {
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "verification code") || strings.Contains(lower, "otp") || strings.Contains(lower, "mfa") || strings.Contains(lower, "two-factor") || strings.Contains(lower, "second factor") || strings.Contains(lower, "authenticator"):
		return "second-factor authentication (2FA/MFA) is not supported"
	case strings.Contains(lower, "password expired") || strings.Contains(lower, "change your password"):
		return "password is expired and must be changed on the server"
	case strings.Contains(lower, "permission denied") || strings.Contains(lower, "unable to authenticate"):
		return "wrong password, or password login is disabled on the server"
	case strings.Contains(lower, "shell") || strings.Contains(lower, "exec") || strings.Contains(lower, "command"):
		return "account may not be allowed to run remote commands"
	default:
		return "login failed"
	}
}

func validateInteractiveAllowedPath(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must start with '/'", p)
	}
	if strings.Contains(p, "*") {
		return fmt.Errorf("path %q must not contain '*' (use directory prefixes)", p)
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return fmt.Errorf("path %q contains invalid control characters", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return fmt.Errorf("path %q must not contain '..'", p)
		}
	}
	if path.Clean(p) == "/" {
		return fmt.Errorf("path cannot be root '/'")
	}
	return nil
}

func runAddServer(ctx context.Context, explicitCfgPath string, opts addOpts, store vault.Store, ioh addIO) error {
	if opts.keyPath != "" && opts.authSet {
		return &config.ConfigError{Msg: "cannot combine --key with --auth"}
	}
	if opts.authSet {
		a := strings.ToLower(strings.TrimSpace(opts.auth))
		if a != "vault" && a != "ssh" {
			return &config.ConfigError{Msg: fmt.Sprintf("invalid --auth mode %q (use 'vault' or 'ssh')", a)}
		}
	}

	cfgPath, err := config.ResolvePath(explicitCfgPath)
	if err != nil {
		return err
	}
	timeouts := loadTimeouts(cfgPath)

	alias := strings.TrimSpace(opts.name)
	for alias == "" {
		if err = ioh.requireTTY("enter server alias (or pass --name)"); err != nil {
			return err
		}
		alias, err = promptLine(ioh, "Server alias (e.g. my-server)", "")
		if err != nil {
			return err
		}
		if alias == "" {
			_, _ = fmt.Fprintln(ioh.errOut, "Server alias cannot be empty.")
		}
	}

	var prevRaw config.HostConfig
	var prevResolved config.HostConfig
	hasPrev := false
	raw, ok, loadErr := config.LoadRawHost(cfgPath, alias)
	if loadErr != nil {
		return loadErr
	}
	if ok {
		prevRaw = raw
		hasPrev = true
		if fullCfg, fullErr := config.Load(cfgPath); fullErr == nil {
			prevResolved = fullCfg.Hosts[alias]
		} else {
			prevResolved = raw
		}
	} else {
		if existing, clash, clashErr := config.FindCaseInsensitiveAlias(cfgPath, alias); clashErr != nil {
			return clashErr
		} else if clash {
			return &config.ConfigError{Msg: fmt.Sprintf("host alias %q conflicts with existing alias %q (case-insensitive)", alias, existing)}
		}
	}

	authMode := determineAddAuthMode(opts, hasPrev, prevResolved)
	if authMode == "system_ssh" {
		if opts.host != "" || opts.portSet || opts.authSet || opts.keyPath != "" || opts.fingerprintSet || (opts.user != "" && opts.user != prevResolved.User) {
			return &config.ConfigError{Msg: fmt.Sprintf("host %q uses use_system_ssh; only --path and --service may be updated via \"rlog add\"", alias)}
		}
		return runUpdateSystemSSH(ctx, cfgPath, alias, prevRaw, prevResolved, opts, timeouts, ioh)
	}

	if authMode == "vault" || authMode == "ssh" {
		if err = vault.AvailableCtx(ctx, store); err != nil {
			return fmt.Errorf("OS credential vault is not available (%w); use \"rlog add --key <path>\" instead", err)
		}
	}

	if hasPrev {
		if err = ioh.requireTTY("confirm overwriting existing host"); err != nil {
			return err
		}
		ans, readErr := promptLine(ioh, fmt.Sprintf("Host %q already exists in %s. Update it? [y/N]", alias, cfgPath), "n")
		if readErr != nil {
			return readErr
		}
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			_, _ = fmt.Fprintln(ioh.out, "Cancelled.")
			return nil
		}
	}

	hostname := strings.TrimSpace(opts.host)
	if hostname == "" && hasPrev && prevResolved.Hostname != "" {
		hostname = prevResolved.Hostname
	}
	for hostname == "" {
		if err = ioh.requireTTY("enter hostname (or pass --host)"); err != nil {
			return err
		}
		hostname, err = promptLine(ioh, "Host (IP or domain)", "")
		if err != nil {
			return err
		}
		if hostname == "" {
			_, _ = fmt.Fprintln(ioh.errOut, "Hostname cannot be empty.")
		}
	}

	port := opts.port
	if !opts.portSet {
		if hasPrev && prevResolved.Port != 0 {
			port = prevResolved.Port
		} else if opts.host == "" {
			for {
				if err = ioh.requireTTY("enter port (or pass --port)"); err != nil {
					return err
				}
				portStr, pErr := promptLine(ioh, "Port", "22")
				if pErr != nil {
					return pErr
				}
				parsed, convErr := strconv.Atoi(portStr)
				if convErr != nil || parsed < 1 || parsed > 65535 {
					_, _ = fmt.Fprintf(ioh.errOut, "Invalid port %q (enter 1-65535).\n", portStr)
					continue
				}
				port = parsed
				break
			}
		}
	}
	if port < 1 || port > 65535 {
		return &config.ConfigError{Msg: fmt.Sprintf("invalid port %d", port)}
	}

	user := strings.TrimSpace(opts.user)
	if user == "" && hasPrev && prevResolved.User != "" {
		user = prevResolved.User
	}
	for user == "" {
		if err = ioh.requireTTY("enter username (or pass --user)"); err != nil {
			return err
		}
		user, err = promptLine(ioh, "Username", "")
		if err != nil {
			return err
		}
		if user == "" || strings.HasPrefix(user, "-") || strings.ContainsAny(user, " \t") {
			_, _ = fmt.Fprintf(ioh.errOut, "Invalid username %q.\n", user)
			user = ""
		}
	}

	rawPaths := cleanList(opts.paths)
	if len(rawPaths) == 0 && hasPrev && len(prevResolved.AllowedPaths) > 0 {
		rawPaths = prevResolved.AllowedPaths
	}
	for len(rawPaths) == 0 {
		if err = ioh.requireTTY("enter allowed log paths (or pass --path)"); err != nil {
			return err
		}
		pathsRaw, pErr := promptLine(ioh, "Allowed log paths (comma-separated, e.g. /var/log/nginx)", "")
		if pErr != nil {
			return pErr
		}
		candidates := splitCSV(pathsRaw)
		if len(candidates) == 0 {
			_, _ = fmt.Fprintln(ioh.errOut, "At least one allowed log path is required.")
			continue
		}
		valid := true
		for _, p := range candidates {
			if pErr = checkGitBashPath(p); pErr != nil {
				_, _ = fmt.Fprintf(ioh.errOut, "%v\n", pErr)
				valid = false
				break
			}
			if pErr = validateInteractiveAllowedPath(p); pErr != nil {
				_, _ = fmt.Fprintf(ioh.errOut, "Invalid path: %v\n", pErr)
				valid = false
				break
			}
		}
		if valid {
			rawPaths = candidates
		}
	}

	services := cleanList(opts.services)
	if !opts.servicesSet {
		if hasPrev {
			services = prevResolved.AllowedServices
		} else if opts.name == "" && opts.host == "" {
			servicesRaw, sErr := promptLine(ioh, "Allowed services (comma-separated, optional)", "")
			if sErr != nil {
				return sErr
			}
			services = splitCSV(servicesRaw)
		}
	}

	if hasPrev && (opts.pathsSet || opts.servicesSet) {
		if opts.pathsSet {
			_, _ = fmt.Fprintf(ioh.out, "Replacing allowed_paths (old: %s -> new: %s)\n", strings.Join(prevResolved.AllowedPaths, ", "), strings.Join(rawPaths, ", "))
		}
		if opts.servicesSet {
			_, _ = fmt.Fprintf(ioh.out, "Replacing allowed_services (old: %s -> new: %s)\n", strings.Join(prevResolved.AllowedServices, ", "), strings.Join(services, ", "))
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	knownHostsPath := filepath.Join(home, ".ssh", "known_hosts")
	if hasPrev && prevResolved.KnownHosts != "" {
		knownHostsPath = expandHomePath(prevResolved.KnownHosts)
	}

	confirmHostKey := func(host, fingerprint string) (bool, error) {
		if cErr := ioh.requireTTY("confirm SSH host key fingerprint (or pass --fingerprint)"); cErr != nil {
			return false, cErr
		}
		ans, readErr := promptLine(ioh, fmt.Sprintf("Unknown host %s (%s). Trust and save to known_hosts? [y/N]", host, fingerprint), "n")
		if readErr != nil {
			return false, readErr
		}
		a := strings.ToLower(strings.TrimSpace(ans))
		return a == "y" || a == "yes", nil
	}

	pathOrServiceOnly := hasPrev && (opts.pathsSet || opts.servicesSet) && !opts.authSet && opts.keyPath == "" && opts.host == "" && !opts.portSet && opts.user == ""
	authChanged := opts.authSet || opts.keyPath != ""

	var (
		setupClient     *setup.Client
		password        string
		passphrase      string
		savedPassphrase bool
		keyFilePath     string
		savedKeyPath    string
		keySigner       ssh.Signer
		usedSavedLogin  bool
	)

	switch authMode {
	case "key":
		rawKey := opts.keyPath
		if rawKey == "" && hasPrev {
			rawKey = prevResolved.KeyPath
		}
		if rawKey == "" {
			return &config.ConfigError{Msg: "SSH key path is required for key authentication"}
		}
		keyFilePath = expandHomePath(rawKey)
		if abs, absErr := filepath.Abs(keyFilePath); absErr == nil {
			keyFilePath = abs
		}
		savedKeyPath = keyFilePath

		needsPass, keyBytes, inspErr := setup.InspectKeyFile(keyFilePath)
		if inspErr != nil {
			return inspErr
		}
		if needsPass {
			if pathOrServiceOnly {
				if saved, gErr := vault.GetKindCtx(ctx, store, alias, user, vault.KindPassphrase); gErr == nil && saved != "" {
					if signer, pErr := setup.ParseKeyBytes(keyBytes, saved); pErr == nil {
						_, _ = fmt.Fprintln(ioh.out, "Verifying saved SSH key login...")
						setupClient, err = setup.DialKey(ctx, hostname, port, user, signer, knownHostsPath, opts.fingerprint, confirmHostKey, timeouts)
						if err == nil {
							usedSavedLogin = true
						}
					}
				}
			}
			if setupClient == nil {
				availErr := vault.AvailableCtx(ctx, store)
				if availErr != nil {
					_, _ = fmt.Fprintln(ioh.out, "OS vault is unavailable; trying ssh-agent for encrypted SSH key...")
					setupClient, err = setup.DialAgent(ctx, hostname, port, user, knownHostsPath, opts.fingerprint, confirmHostKey, timeouts)
					if err != nil {
						return fmt.Errorf("SSH key is passphrase-protected, OS vault is unavailable (%w), and ssh-agent login failed: %w", availErr, err)
					}
				} else {
					if err = ioh.requireTTY("enter SSH key passphrase"); err != nil {
						return err
					}
					passphrase, err = ioh.promptPassword("Key passphrase")
					if err != nil {
						return err
					}
					keySigner, err = setup.ParseKeyBytes(keyBytes, passphrase)
					if err != nil {
						return fmt.Errorf("unlock SSH private key: %w", err)
					}
					_, _ = fmt.Fprintln(ioh.out, "Verifying SSH key login...")
					setupClient, err = setup.DialKey(ctx, hostname, port, user, keySigner, knownHostsPath, opts.fingerprint, confirmHostKey, timeouts)
					if err != nil {
						return fmt.Errorf("SSH key login failed (%s): %w", diagnoseSSHLoginErr(err), err)
					}
				}
			}
		} else {
			keySigner, err = setup.ParseKeyBytes(keyBytes, "")
			if err != nil {
				return fmt.Errorf("unlock SSH private key: %w", err)
			}
			_, _ = fmt.Fprintln(ioh.out, "Verifying SSH key login...")
			setupClient, err = setup.DialKey(ctx, hostname, port, user, keySigner, knownHostsPath, opts.fingerprint, confirmHostKey, timeouts)
			if err != nil {
				return fmt.Errorf("SSH key login failed (%s): %w", diagnoseSSHLoginErr(err), err)
			}
		}

	case "ssh", "vault":
		if pathOrServiceOnly && authMode == "ssh" && prevResolved.UseVaultKey {
			if savedPEM, gErr := vault.GetKindCtx(ctx, store, alias, user, vault.KindSSHKey); gErr == nil && savedPEM != "" {
				if signer, _, pErr := setup.PublicKeyBlobFromPEM([]byte(savedPEM)); pErr == nil {
					_, _ = fmt.Fprintln(ioh.out, "Verifying saved vault SSH key login...")
					setupClient, err = setup.DialKey(ctx, hostname, port, user, signer, knownHostsPath, opts.fingerprint, confirmHostKey, timeouts)
					if err == nil {
						usedSavedLogin = true
					} else {
						_, _ = fmt.Fprintf(ioh.errOut, "warning: saved vault SSH key failed (%v); prompting for password\n", err)
					}
				}
			}
		}
		if setupClient == nil && pathOrServiceOnly && authMode == "vault" && prevResolved.UseKeyring {
			if savedPW, gErr := vault.GetKindCtx(ctx, store, alias, user, vault.KindPassword); gErr == nil && savedPW != "" {
				_, _ = fmt.Fprintln(ioh.out, "Verifying saved password login...")
				setupClient, err = setup.DialPassword(ctx, hostname, port, user, savedPW, knownHostsPath, opts.fingerprint, confirmHostKey, timeouts)
				if err == nil {
					password = savedPW
					usedSavedLogin = true
				} else {
					_, _ = fmt.Fprintf(ioh.errOut, "warning: saved password failed (%s); prompting once\n", diagnoseSSHLoginErr(err))
				}
			}
		}
		for setupClient == nil {
			if err = ioh.requireTTY("enter SSH password"); err != nil {
				return err
			}
			password, err = ioh.promptPassword("Password")
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintln(ioh.out, "Verifying login...")
			setupClient, err = setup.DialPassword(ctx, hostname, port, user, password, knownHostsPath, opts.fingerprint, confirmHostKey, timeouts)
			if err != nil {
				_, _ = fmt.Fprintf(ioh.errOut, "SSH login failed (%s): %v\n", diagnoseSSHLoginErr(err), err)
				if strings.Contains(strings.ToLower(err.Error()), "unable to authenticate") {
					ans, readErr := promptLine(ioh, "Try another password? [y/N]", "n")
					if readErr != nil {
						return readErr
					}
					if a := strings.ToLower(strings.TrimSpace(ans)); a == "y" || a == "yes" {
						continue
					}
				}
				return fmt.Errorf("SSH login failed: %w", err)
			}
		}
	}
	defer func() { _ = setupClient.Close() }()

	finalPaths, err := verifyAndConfirmPaths(ctx, setupClient.Exec, rawPaths, alias, user, ioh)
	if err != nil {
		return err
	}

	patch := buildHostPatch(hasPrev, authChanged, authMode, hostname, port, user, knownHostsPath, finalPaths, opts.pathsSet, services, opts.servicesSet, savedKeyPath, prevRaw, prevResolved)
	if err = config.ValidatePatchHost(cfgPath, alias, patch); err != nil {
		return err
	}

	var (
		installedVaultKey bool
		installedSigner   ssh.Signer
		installedBlob     string
		installedLabel    string
		savedKind         vault.SecretKind
		savedSecret       bool
		hadPrevSecret     bool
		prevSecretVal     string
		prevVaultKeyPEM   string
	)
	restoreSavedSecret := func() {
		if !savedSecret {
			return
		}
		if hadPrevSecret {
			if rErr := store.SetKind(alias, user, savedKind, prevSecretVal); rErr != nil {
				_, _ = fmt.Fprintf(ioh.errOut, "warning: could not restore previous OS vault entry (%s): %v\n", savedKind, rErr)
			}
		} else {
			if rErr := store.DeleteKind(alias, user, savedKind); rErr != nil && !errors.Is(rErr, vault.ErrNotFound) {
				_, _ = fmt.Fprintf(ioh.errOut, "warning: could not clean up new OS vault entry (%s): %v\n", savedKind, rErr)
			}
		}
	}

	switch authMode {
	case "vault":
		if !usedSavedLogin {
			if existing, getErr := store.GetKind(alias, user, vault.KindPassword); getErr == nil {
				hadPrevSecret = true
				prevSecretVal = existing
			}
			if err = store.SetKind(alias, user, vault.KindPassword, password); err != nil {
				return fmt.Errorf("save password to OS vault: %w", err)
			}
			savedKind = vault.KindPassword
			savedSecret = true
		}

	case "ssh":
		if !usedSavedLogin {
			if err = ioh.requireTTY("confirm adding a restricted SSH key to authorized_keys"); err != nil {
				return err
			}
			ans, readErr := promptLine(ioh, fmt.Sprintf("This will add a restricted rLog public key to %s@%s:~/.ssh/authorized_keys. Continue? [y/N]", user, hostname), "n")
			if readErr != nil {
				return readErr
			}
			if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
				_, _ = fmt.Fprintln(ioh.out, "Cancelled.")
				return nil
			}
			if existing, getErr := store.GetKind(alias, user, vault.KindSSHKey); getErr == nil {
				hadPrevSecret = true
				prevSecretVal = existing
				if hasPrev && prevResolved.User == user {
					prevVaultKeyPEM = existing
				}
			}
			privPEM, restrictedLine, keyBlob, label, genErr := setup.GenerateVaultEd25519Key(alias)
			if genErr != nil {
				return genErr
			}
			signer, _, parseErr := setup.PublicKeyBlobFromPEM(privPEM)
			if parseErr != nil {
				return parseErr
			}
			maybeInstalled, instErr := setup.InstallVaultPublicKey(ctx, setupClient, hostname, port, user, signer, restrictedLine, keyBlob, knownHostsPath, timeouts)
			if instErr != nil {
				if maybeInstalled {
					_, _ = fmt.Fprintf(ioh.errOut, "warning: the connection dropped during key install; key %q may have been added to ~/.ssh/authorized_keys\n", label)
				}
				return instErr
			}
			_, _ = fmt.Fprintf(ioh.out, "Installed restricted SSH key (%s)\n", label)
			installedVaultKey = true
			installedSigner = signer
			installedBlob = keyBlob
			installedLabel = label

			if err = store.SetKind(alias, user, vault.KindSSHKey, string(privPEM)); err != nil {
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), timeouts.Cmd)
				if _, rbErr := setup.RemovePublicKey(rbCtx, hostname, port, user, installedSigner, installedBlob, knownHostsPath, timeouts); rbErr != nil {
					_, _ = fmt.Fprintf(ioh.errOut, "warning: could not roll back installed SSH key %q: %v\n", installedLabel, rbErr)
				}
				rbCancel()
				return fmt.Errorf("save SSH private key to OS vault: %w", err)
			}
			savedKind = vault.KindSSHKey
			savedSecret = true
		}

	case "key":
		if passphrase != "" {
			if existing, getErr := store.GetKind(alias, user, vault.KindPassphrase); getErr == nil {
				hadPrevSecret = true
				prevSecretVal = existing
			}
			if err = store.SetKind(alias, user, vault.KindPassphrase, passphrase); err != nil {
				return fmt.Errorf("save key passphrase to OS vault: %w", err)
			}
			savedKind = vault.KindPassphrase
			savedSecret = true
			savedPassphrase = true
		}
	}

	if err = config.PatchHost(cfgPath, alias, patch); err != nil {
		restoreSavedSecret()
		if installedVaultKey {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), timeouts.Cmd)
			if _, rbErr := setup.RemovePublicKey(rbCtx, hostname, port, user, installedSigner, installedBlob, knownHostsPath, timeouts); rbErr != nil {
				_, _ = fmt.Fprintf(ioh.errOut, "warning: could not roll back installed SSH key %q on server: %v\n", installedLabel, rbErr)
			}
			rbCancel()
		}
		return err
	}

	if hasPrev {
		nextResolved := prevResolved
		if fullCfg, fErr := config.Load(cfgPath); fErr == nil {
			nextResolved = fullCfg.Hosts[alias]
		}
		cleanupPreviousLogin(ctx, alias, prevResolved, nextResolved, prevVaultKeyPEM, savedPassphrase, timeouts, store, ioh.errOut)
	}

	_, _ = fmt.Fprintf(ioh.out, "Saved host %q to %s\n", alias, cfgPath)
	_, _ = fmt.Fprintln(ioh.out, "Restart your AI app if rlog MCP is running so it reloads the host list.")
	return nil
}

func determineAddAuthMode(opts addOpts, hasPrev bool, prev config.HostConfig) string {
	if opts.keyPath != "" {
		return "key"
	}
	if opts.authSet {
		return strings.ToLower(strings.TrimSpace(opts.auth))
	}
	if hasPrev {
		switch {
		case prev.UseSystemSSH:
			return "system_ssh"
		case prev.UseVaultKey:
			return "ssh"
		case prev.KeyPath != "":
			return "key"
		case prev.UseKeyring:
			return "vault"
		}
	}
	return "vault"
}

func runUpdateSystemSSH(ctx context.Context, cfgPath, alias string, prevRaw, prevResolved config.HostConfig, opts addOpts, timeouts setup.Timeouts, ioh addIO) error {
	if err := ioh.requireTTY("confirm updating existing host"); err != nil {
		return err
	}
	ans, readErr := promptLine(ioh, fmt.Sprintf("Host %q already exists in %s. Update it? [y/N]", alias, cfgPath), "n")
	if readErr != nil {
		return readErr
	}
	if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
		_, _ = fmt.Fprintln(ioh.out, "Cancelled.")
		return nil
	}
	rawPaths := prevResolved.AllowedPaths
	if opts.pathsSet {
		rawPaths = cleanList(opts.paths)
		if len(rawPaths) == 0 {
			return &config.ConfigError{Msg: "at least one allowed log path is required"}
		}
		_, _ = fmt.Fprintf(ioh.out, "Replacing allowed_paths (old: %s -> new: %s)\n", strings.Join(prevResolved.AllowedPaths, ", "), strings.Join(rawPaths, ", "))
	}
	services := prevResolved.AllowedServices
	if opts.servicesSet {
		services = cleanList(opts.services)
		_, _ = fmt.Fprintf(ioh.out, "Replacing allowed_services (old: %s -> new: %s)\n", strings.Join(prevResolved.AllowedServices, ", "), strings.Join(services, ", "))
	}

	runner := &sshclient.SysSSHRunner{ConnectTimeout: timeouts.Connect}
	execFn := func(c context.Context, cmd string) (string, string, error) {
		cmdCtx, cancel := context.WithTimeout(
			sshclient.WithTimeoutLabel(c, fmt.Sprintf("command timed out after %s (cmd_timeout in config.yaml)", timeouts.Cmd)),
			timeouts.Cmd,
		)
		defer cancel()
		res, err := runner.Run(cmdCtx, prevResolved, cmd, 4096)
		if err != nil {
			return "", "", err
		}
		if res.ExitCode != 0 {
			return res.Stdout, res.Stderr, fmt.Errorf("exit code %d", res.ExitCode)
		}
		return res.Stdout, res.Stderr, nil
	}

	_ = prevRaw
	var patch config.HostPatch
	if opts.pathsSet {
		finalPaths, err := verifyAndConfirmPaths(ctx, execFn, rawPaths, alias, prevResolved.User, ioh)
		if err != nil {
			return err
		}
		patch.AllowedPaths = &finalPaths
	}
	if opts.servicesSet {
		patch.AllowedServices = &services
	}
	if err := config.PatchHost(cfgPath, alias, patch); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(ioh.out, "Saved host %q to %s\n", alias, cfgPath)
	_, _ = fmt.Fprintln(ioh.out, "Restart your AI app if rlog MCP is running so it reloads the host list.")
	return nil
}

func verifyAndConfirmPaths(ctx context.Context, execFn setup.ExecFunc, rawPaths []string, alias, user string, ioh addIO) ([]string, error) {
	remoteHome, pathChecks, err := setup.VerifyRemotePaths(ctx, execFn, rawPaths, alias, user)
	if err != nil {
		return nil, err
	}
	finalPaths := make([]string, 0, len(pathChecks))
	for _, pc := range pathChecks {
		selected := pc.Resolved
		switch {
		case pc.HasPlaceholder && pc.PlaceholderMismatch:
			if err = ioh.requireTTY(fmt.Sprintf("confirm real path for %s", pc.Original)); err != nil {
				return nil, err
			}
			ans, readErr := promptLine(ioh, fmt.Sprintf("%s resolves to %s. Enter the path to save", pc.Expanded, pc.Resolved), pc.Resolved)
			if readErr != nil {
				return nil, readErr
			}
			selected = ans
			if selected != pc.Resolved {
				_, reChecks, reErr := setup.VerifyRemotePaths(ctx, execFn, []string{selected}, alias, user)
				if reErr != nil {
					return nil, reErr
				}
				if len(reChecks) > 0 && !reChecks[0].HasPlaceholder {
					selected = reChecks[0].Resolved
				}
			}
		case pc.HasPlaceholder:
			selected = pc.Original
		case pc.Symlinked:
			_, _ = fmt.Fprintf(ioh.out, "note: %s is a symlink; saving real path %s\n", pc.Expanded, pc.Resolved)
		}
		checkPath := pc.Resolved
		if !pc.HasPlaceholder || pc.PlaceholderMismatch {
			checkPath = selected
		}
		if isBroadPath(checkPath, remoteHome) {
			if err = ioh.requireTTY(fmt.Sprintf("confirm broad allowed path %s", checkPath)); err != nil {
				return nil, err
			}
			ans, readErr := promptLine(ioh, fmt.Sprintf("Warning: %s is a broad or home directory. Allow everything under it? [y/N]", checkPath), "n")
			if readErr != nil {
				return nil, readErr
			}
			if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
				return nil, fmt.Errorf("aborted: path %q was not confirmed", checkPath)
			}
		}
		finalPaths = append(finalPaths, selected)
	}
	return finalPaths, nil
}

func buildHostPatch(
	hasPrev bool,
	authChanged bool,
	authMode string,
	hostname string,
	port int,
	user string,
	knownHostsPath string,
	finalPaths []string,
	pathsSet bool,
	services []string,
	servicesSet bool,
	keyPath string,
	prevRaw config.HostConfig,
	prevResolved config.HostConfig,
) config.HostPatch {
	patch := config.HostPatch{}
	if !hasPrev || pathsSet {
		patch.AllowedPaths = &finalPaths
	}
	if !hasPrev || hostname != prevResolved.Hostname {
		patch.Hostname = &hostname
	}
	if !hasPrev || port != prevResolved.Port {
		patch.Port = &port
	}
	if !hasPrev || user != prevResolved.User {
		patch.User = &user
	}
	if (!hasPrev && len(services) > 0) || servicesSet {
		patch.AllowedServices = &services
	}
	if !hasPrev && knownHostsPath != "" {
		kh := "~/.ssh/known_hosts"
		patch.KnownHosts = &kh
	}
	if !hasPrev || authChanged {
		f := false
		t := true
		empty := ""
		switch authMode {
		case "vault":
			patch.UseKeyring = &t
			if hasPrev && (prevResolved.UseVaultKey || prevRaw.Profile != "") {
				patch.UseVaultKey = &f
			}
			if hasPrev && (prevResolved.KeyPath != "" || prevRaw.Profile != "") {
				patch.KeyPath = &empty
			}
			if hasPrev && (prevResolved.UseAgent || prevRaw.Profile != "") {
				patch.UseAgent = &f
			}
		case "ssh":
			patch.UseVaultKey = &t
			if hasPrev && (prevResolved.UseKeyring || prevRaw.Profile != "") {
				patch.UseKeyring = &f
			}
			if hasPrev && (prevResolved.KeyPath != "" || prevRaw.Profile != "") {
				patch.KeyPath = &empty
			}
			if hasPrev && (prevResolved.UseAgent || prevRaw.Profile != "") {
				patch.UseAgent = &f
			}
		case "key":
			patch.KeyPath = &keyPath
			if hasPrev && (prevResolved.UseKeyring || prevRaw.Profile != "") {
				patch.UseKeyring = &f
			}
			if hasPrev && (prevResolved.UseVaultKey || prevRaw.Profile != "") {
				patch.UseVaultKey = &f
			}
		}
	}
	return patch
}

func cleanupPreviousLogin(
	ctx context.Context,
	alias string,
	prev, next config.HostConfig,
	prevVaultKeyPEM string,
	savedPassphrase bool,
	timeouts setup.Timeouts,
	store vault.Store,
	errOut io.Writer,
) {
	if prev.User == "" {
		return
	}
	sameUser := prev.User == next.User
	prevPort := prev.Port
	if prevPort == 0 {
		prevPort = config.DefaultPort
	}
	prevKnownHosts := expandHomePath(prev.KnownHosts)
	if prevKnownHosts == "" {
		prevKnownHosts = expandHomePath("~/.ssh/known_hosts")
	}

	if prev.UseVaultKey {
		pemToRemove := prevVaultKeyPEM
		if pemToRemove == "" && (!next.UseVaultKey || !sameUser) {
			if loaded, err := store.GetKind(alias, prev.User, vault.KindSSHKey); err == nil {
				pemToRemove = loaded
			}
		}
		if pemToRemove != "" {
			if signer, blob, parseErr := setup.PublicKeyBlobFromPEM([]byte(pemToRemove)); parseErr == nil {
				if _, rmErr := setup.RemovePublicKey(ctx, prev.Hostname, prevPort, prev.User, signer, blob, prevKnownHosts, timeouts); rmErr != nil {
					_, _ = fmt.Fprintf(errOut, "warning: could not remove previous SSH key from server: %v\n", rmErr)
				}
			}
		}
		if !next.UseVaultKey || !sameUser {
			if delErr := store.DeleteKind(alias, prev.User, vault.KindSSHKey); delErr != nil && !errors.Is(delErr, vault.ErrNotFound) {
				_, _ = fmt.Fprintf(errOut, "warning: could not delete previous vault SSH key: %v\n", delErr)
			}
		}
	}
	if prev.UseKeyring && (!next.UseKeyring || !sameUser) {
		if delErr := store.DeleteKind(alias, prev.User, vault.KindPassword); delErr != nil && !errors.Is(delErr, vault.ErrNotFound) {
			_, _ = fmt.Fprintf(errOut, "warning: could not delete previous vault password: %v\n", delErr)
		}
	}
	if prev.KeyPath != "" && (expandHomePath(next.KeyPath) != expandHomePath(prev.KeyPath) || !sameUser) {
		// Preserve the new passphrase when switching between two encrypted key files for the same user.
		if !sameUser || !savedPassphrase {
			if delErr := store.DeleteKind(alias, prev.User, vault.KindPassphrase); delErr != nil && !errors.Is(delErr, vault.ErrNotFound) {
				_, _ = fmt.Fprintf(errOut, "warning: could not delete previous vault passphrase: %v\n", delErr)
			}
		}
	}
}

func runRemoveServer(ctx context.Context, explicitCfgPath, alias string, force bool, store vault.Store, ioh addIO) error {
	cfgPath, err := config.ResolvePath(explicitCfgPath)
	if err != nil {
		return err
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	target, ok := cfg.Hosts[alias]
	if !ok {
		return &config.ConfigError{Msg: fmt.Sprintf("host %q not found in %s", alias, cfgPath)}
	}
	if err = config.ValidateRemoveHost(cfgPath, alias); err != nil {
		return err
	}

	timeouts := setup.Timeouts{
		Connect: cfg.Defaults.ConnectTimeout,
		Cmd:     cfg.Defaults.CmdTimeout,
	}
	knownHosts := expandHomePath(target.KnownHosts)
	if knownHosts == "" {
		knownHosts = expandHomePath("~/.ssh/known_hosts")
	}

	if target.UseVaultKey {
		privPEM, getErr := vault.GetKindCtx(ctx, store, alias, target.User, vault.KindSSHKey)
		switch {
		case errors.Is(getErr, vault.ErrNotFound):
			_, _ = fmt.Fprintf(ioh.errOut, "warning: SSH key for %q is missing from OS vault; it may still work on %s@%s:%d (key label rlog:%s@*)\n", alias, target.User, target.Hostname, target.Port, alias)
		case getErr != nil:
			if !force {
				return fmt.Errorf("read SSH key from OS vault: %w", getErr)
			}
			_, _ = fmt.Fprintf(ioh.errOut, "warning: could not read SSH key from OS vault (%v); skipped remote key removal for %s@%s:%d (key label rlog:%s@*)\n", getErr, target.User, target.Hostname, target.Port, alias)
		default:
			signer, blob, parseErr := setup.PublicKeyBlobFromPEM([]byte(privPEM))
			if parseErr != nil {
				if !force {
					return fmt.Errorf("parse SSH key from OS vault: %w", parseErr)
				}
				_, _ = fmt.Fprintf(ioh.errOut, "warning: could not parse SSH key from OS vault (%v); skipped remote key removal for %s@%s:%d (key label rlog:%s@*)\n", parseErr, target.User, target.Hostname, target.Port, alias)
			} else {
				alreadyRejected, rmErr := setup.RemovePublicKey(ctx, target.Hostname, target.Port, target.User, signer, blob, knownHosts, timeouts)
				if rmErr != nil {
					if !force {
						return fmt.Errorf("could not remove SSH key from server (%w); host was kept because the key may still be active (use --force to remove only the local copy)", rmErr)
					}
					_, _ = fmt.Fprintf(ioh.errOut, "warning: skipped remote key removal for %s@%s:%d (key label rlog:%s@*)\n", target.User, target.Hostname, target.Port, alias)
				} else if alreadyRejected {
					_, _ = fmt.Fprintf(ioh.errOut, "note: server rejected the SSH key for %q; treated as already removed (a locked account looks the same)\n", alias)
				}
			}
		}
	}

	if target.User != "" {
		var kindsToDelete []vault.SecretKind
		if target.UseKeyring {
			kindsToDelete = append(kindsToDelete, vault.KindPassword)
		}
		if target.UseVaultKey {
			kindsToDelete = append(kindsToDelete, vault.KindSSHKey)
		}
		if target.KeyPath != "" && vault.AvailableCtx(ctx, store) == nil {
			kindsToDelete = append(kindsToDelete, vault.KindPassphrase)
		}
		for _, kind := range kindsToDelete {
			if delErr := store.DeleteKind(alias, target.User, kind); delErr != nil && !errors.Is(delErr, vault.ErrNotFound) {
				if !force {
					return fmt.Errorf("delete %s from OS vault: %w", kind, delErr)
				}
				_, _ = fmt.Fprintf(ioh.errOut, "warning: could not delete %s from OS vault: %v\n", kind, delErr)
			}
		}
	}

	if _, err = config.RemoveHost(cfgPath, alias); err != nil {
		return err
	}

	if target.KeyPath != "" {
		_, _ = fmt.Fprintf(ioh.out, "note: key file %s was left untouched and still works on the server. Remove its line from ~/.ssh/authorized_keys on the server if you want to revoke it.\n", target.KeyPath)
	}
	_, _ = fmt.Fprintf(ioh.out, "Removed host %q from %s\n", alias, cfgPath)
	_, _ = fmt.Fprintln(ioh.out, "Restart your AI app if rlog MCP is running so it reloads the host list.")
	return nil
}

func expandHomePath(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return p
		}
		if p == "~" {
			return home
		}
		return filepath.Join(home, p[2:])
	}
	return p
}

func promptLine(ioh addIO, label, def string) (string, error) {
	if def != "" {
		_, _ = fmt.Fprintf(ioh.out, "%s [%s]: ", label, def)
	} else {
		_, _ = fmt.Fprintf(ioh.out, "%s: ", label)
	}
	line, err := ioh.in.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	val := strings.TrimSpace(line)
	if val == "" {
		return def, nil
	}
	return val, nil
}

func promptPassword(label string) (string, error) {
	fmt.Printf("%s: ", label)
	b, err := term.ReadPassword(int(os.Stdin.Fd())) // #nosec G115 -- stdin fd fits in int on supported platforms.
	fmt.Println()
	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}
	return string(b), nil
}

func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cleanList(items []string) []string {
	var out []string
	for _, item := range items {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func stripTerminalControlCodes(s string) string {
	s = ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func printResult(res reader.ReadResult, jsonOut bool) error {
	if jsonOut {
		return writeJSON(res)
	}
	out := res.Content
	// #nosec G115 -- stdout fd fits in int on supported platforms.
	if term.IsTerminal(int(os.Stdout.Fd())) {
		out = stripTerminalControlCodes(out)
	}
	fmt.Print(out)
	// #nosec G115 -- stderr fd fits in int on supported platforms.
	stderrTTY := term.IsTerminal(int(os.Stderr.Fd()))
	for _, note := range res.Notes {
		if stderrTTY {
			note = stripTerminalControlCodes(note)
		}
		fmt.Fprintf(os.Stderr, "[rlog] %s\n", note)
	}
	return nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
