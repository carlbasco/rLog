package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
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

var version = "dev"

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
	name        string
	host        string
	port        int
	portSet     bool
	user        string
	paths       []string
	units       []string
	unitsSet    bool
	auth        string
	authSet     bool
	keyPath     string
	fingerprint string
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
		red, err := redact.New(cfg.Defaults.RedactEnabled(), cfg.RedactPatterns)
		if err != nil {
			return nil, &config.ConfigError{Msg: "invalid redact_patterns", Err: err}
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
			ao.unitsSet = cmd.Flags().Changed("unit")
			ao.authSet = cmd.Flags().Changed("auth")
			return runAddServer(cmd.Context(), opts.configPath, ao, vault.KeyringStore{})
		},
	}
	addCmd.Flags().StringVar(&ao.name, "name", "", "Host alias in config.yaml")
	addCmd.Flags().StringVar(&ao.host, "host", "", "Server hostname or IP address")
	addCmd.Flags().IntVar(&ao.port, "port", 22, "SSH port")
	addCmd.Flags().StringArrayVar(&ao.paths, "path", nil, "Allowed remote log directory (repeatable)")
	addCmd.Flags().StringArrayVar(&ao.units, "unit", nil, "Allowed systemd unit name (repeatable)")
	addCmd.Flags().StringVar(&ao.auth, "auth", "vault", "Authentication method: vault (default) or ssh")
	addCmd.Flags().StringVar(&ao.keyPath, "key", "", "Path to an existing OpenSSH private key file")
	addCmd.Flags().StringVar(&ao.fingerprint, "fingerprint", "", "Expected server SSH host key fingerprint (SHA256:...)")
	root.AddCommand(addCmd)

	var removeForce bool
	removeCmd := &cobra.Command{
		Use:   "remove <host>",
		Short: "Remove a host, deleting its server key (if managed by rLog), OS vault entry, and config entry",
		Args:  wrapArgs(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRemoveServer(cmd.Context(), opts.configPath, args[0], removeForce, vault.KeyringStore{})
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
		Short: "List configured allowlisted hosts, users, paths, and systemd units",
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
				if len(h.AllowedUnits) > 0 {
					fmt.Printf("  units: %s\n", strings.Join(h.AllowedUnits, ", "))
				}
			}
			return nil
		},
	})

	var lsGlob string
	var lsLimit int
	lsCmd := &cobra.Command{
		Use:   "ls <host> [dir]",
		Short: "List files in an allowlisted remote log directory",
		Args:  wrapArgs(cobra.RangeArgs(1, 2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			dir := ""
			if len(args) == 2 {
				dir = args[1]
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
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
		},
	}
	lsCmd.Flags().StringVar(&lsGlob, "glob", "", "Filter filenames by glob pattern (e.g. *.log)")
	lsCmd.Flags().IntVar(&lsLimit, "limit", 100, "Maximum entries to return")
	root.AddCommand(lsCmd)

	var tailLines int
	tailCmd := &cobra.Command{
		Use:   "tail <host> <path>",
		Short: "Read the last N lines of a remote log file",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
		},
	}
	tailCmd.Flags().IntVarP(&tailLines, "lines", "n", 100, "Number of lines to read")
	root.AddCommand(tailCmd)

	var headLines int
	headCmd := &cobra.Command{
		Use:   "head <host> <path>",
		Short: "Read the first N lines of a remote log file",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
		},
	}
	headCmd.Flags().IntVarP(&headLines, "lines", "n", 100, "Number of lines to read")
	root.AddCommand(headCmd)

	var readStart, readEnd int
	readCmd := &cobra.Command{
		Use:   "read <host> <path>",
		Short: "Read a 1-indexed line range from a remote log file",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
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
		Short: "Search a remote log file or directory (.gz uses zgrep automatically)",
		Args:  wrapArgs(cobra.ExactArgs(3)),
		RunE: func(cmd *cobra.Command, args []string) error {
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
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
		},
	}
	grepCmd.Flags().StringVar(&grepGlob, "glob", "", "Filter filenames by glob when searching a directory")
	grepCmd.Flags().BoolVar(&grepLatest, "latest", false, "Return the last matches in each file instead of the first")
	grepCmd.Flags().IntVar(&grepMaxFiles, "max-files", 10, "Maximum newest files to search in a directory")
	grepCmd.Flags().BoolVarP(&grepIgnoreCase, "ignore-case", "i", false, "Case-insensitive match")
	grepCmd.Flags().BoolVarP(&grepFixed, "fixed-strings", "F", false, "Treat pattern as literal text")
	grepCmd.Flags().IntVarP(&grepContext, "context", "C", 0, "Context lines around each match (max 5)")
	grepCmd.Flags().IntVarP(&grepMaxMatches, "max-matches", "m", 50, "Maximum matching lines across the whole search")
	root.AddCommand(grepCmd)

	var journalLines int
	var journalSince, journalPriority string
	journalCmd := &cobra.Command{
		Use:   "journal <host> <unit>",
		Short: "Read journalctl output for an allowlisted systemd unit",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Journal(cmd.Context(), reader.JournalRequest{
				Host:     args[0],
				User:     opts.user,
				Unit:     args[1],
				Lines:    journalLines,
				Since:    journalSince,
				Priority: journalPriority,
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
		},
	}
	journalCmd.Flags().IntVarP(&journalLines, "lines", "n", 100, "Number of journal entries")
	journalCmd.Flags().StringVar(&journalSince, "since", "", "journalctl --since expression (e.g. \"1 hour ago\")")
	journalCmd.Flags().StringVar(&journalPriority, "priority", "", "Priority level (emerg..debug or 0..7)")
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
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
		},
	})

	root.AddCommand(&cobra.Command{
		Use:   "service <host> <unit>",
		Short: "Read systemctl status for an allowlisted systemd unit",
		Args:  wrapArgs(cobra.ExactArgs(2)),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.ServiceStatus(cmd.Context(), reader.ServiceStatusRequest{
				Host: args[0],
				User: opts.user,
				Unit: args[1],
			})
			if err != nil {
				return err
			}
			return printResult(res, opts.jsonOut, r.Cfg.Defaults.MaxBytes)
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

func requireTTY(reason string) error {
	// #nosec G115 -- stdin fd fits in int on supported platforms.
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return &config.ConfigError{Msg: fmt.Sprintf("interactive terminal required to %s", reason)}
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

func runAddServer(ctx context.Context, explicitCfgPath string, opts addOpts, store vault.Store) error {
	if opts.keyPath != "" && opts.authSet {
		return &config.ConfigError{Msg: "cannot combine --key with --auth"}
	}
	authMode := strings.ToLower(strings.TrimSpace(opts.auth))
	if opts.keyPath != "" {
		authMode = "key"
	} else if authMode != "vault" && authMode != "ssh" {
		return &config.ConfigError{Msg: fmt.Sprintf("invalid --auth mode %q (use 'vault' or 'ssh')", authMode)}
	}

	if authMode == "vault" || authMode == "ssh" {
		if err := store.Available(); err != nil {
			return fmt.Errorf("OS credential vault is not available (%w); use \"rlog add --key <path>\" instead", err)
		}
	}

	cfgPath, err := config.ResolvePath(explicitCfgPath)
	if err != nil {
		return err
	}

	in := bufio.NewReader(os.Stdin)
	alias := strings.TrimSpace(opts.name)
	if alias == "" {
		if err = requireTTY("enter server alias (or pass --name)"); err != nil {
			return err
		}
		alias, err = promptLine(in, "Server alias (e.g. prod-api)", "")
		if err != nil {
			return err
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
		if err = requireTTY("confirm overwriting existing host"); err != nil {
			return err
		}
		if prevRaw.Profile != "" || prevRaw.UseSystemSSH {
			fmt.Fprintf(os.Stderr, "note: overwriting host %q will replace its profile/use_system_ssh settings with explicit fields\n", alias)
		}
		ans, readErr := promptLine(in, fmt.Sprintf("Host %q already exists in %s. Overwrite? [y/N]", alias, cfgPath), "n")
		if readErr != nil {
			return readErr
		}
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			fmt.Println("Cancelled.")
			return nil
		}
	}

	hostname := strings.TrimSpace(opts.host)
	if hostname == "" {
		if hasPrev && prevRaw.Hostname != "" {
			hostname = prevRaw.Hostname
		} else {
			if err = requireTTY("enter hostname (or pass --host)"); err != nil {
				return err
			}
			hostname, err = promptLine(in, "Host (IP or domain)", "")
			if err != nil {
				return err
			}
		}
	}

	port := opts.port
	if !opts.portSet {
		if hasPrev && prevRaw.Port != 0 {
			port = prevRaw.Port
		} else if opts.host == "" {
			if err = requireTTY("enter port (or pass --port)"); err != nil {
				return err
			}
			portStr, pErr := promptLine(in, "Port", "22")
			if pErr != nil {
				return pErr
			}
			port, err = strconv.Atoi(portStr)
			if err != nil {
				return &config.ConfigError{Msg: fmt.Sprintf("invalid port %q", portStr)}
			}
		}
	}
	if port < 1 || port > 65535 {
		return &config.ConfigError{Msg: fmt.Sprintf("invalid port %d", port)}
	}

	user := strings.TrimSpace(opts.user)
	if user == "" {
		if hasPrev && prevRaw.User != "" {
			user = prevRaw.User
		} else {
			if err = requireTTY("enter username (or pass --user)"); err != nil {
				return err
			}
			user, err = promptLine(in, "Username", "")
			if err != nil {
				return err
			}
		}
	}

	rawPaths := cleanList(opts.paths)
	if len(rawPaths) == 0 {
		if hasPrev && len(prevRaw.AllowedPaths) > 0 {
			rawPaths = prevRaw.AllowedPaths
		} else {
			if err = requireTTY("enter allowed log paths (or pass --path)"); err != nil {
				return err
			}
			pathsRaw, pErr := promptLine(in, "Allowed log paths (comma-separated, e.g. /var/log/nginx)", "")
			if pErr != nil {
				return pErr
			}
			rawPaths = splitCSV(pathsRaw)
		}
	}
	if len(rawPaths) == 0 {
		return &config.ConfigError{Msg: "at least one allowed log path is required"}
	}

	units := cleanList(opts.units)
	if !opts.unitsSet {
		if hasPrev {
			units = prevRaw.AllowedUnits
		} else if opts.name == "" && opts.host == "" {
			unitsRaw, uErr := promptLine(in, "Allowed systemd units (comma-separated, optional)", "")
			if uErr != nil {
				return uErr
			}
			units = splitCSV(unitsRaw)
		}
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	knownHostsPath := filepath.Join(home, ".ssh", "known_hosts")

	confirmHostKey := func(host, fingerprint string) (bool, error) {
		if cErr := requireTTY("confirm SSH host key fingerprint (or pass --fingerprint)"); cErr != nil {
			return false, cErr
		}
		ans, readErr := promptLine(in, fmt.Sprintf("Unknown host %s (%s). Trust and save to known_hosts? [y/N]", host, fingerprint), "n")
		if readErr != nil {
			return false, readErr
		}
		ans = strings.ToLower(strings.TrimSpace(ans))
		return ans == "y" || ans == "yes", nil
	}

	var (
		activeClient *ssh.Client
		password     string
		passphrase   string
		keyFilePath  string
		keySigner    ssh.Signer
	)

	if authMode == "key" {
		keyFilePath = expandHomePath(opts.keyPath)
		needsPass, keyBytes, inspErr := setup.InspectKeyFile(keyFilePath)
		if inspErr != nil {
			return inspErr
		}
		if needsPass {
			if availErr := store.Available(); availErr != nil {
				return fmt.Errorf("SSH key is passphrase-protected and OS vault is unavailable (%w); load the key into ssh-agent or use an unencrypted key", availErr)
			}
			if err = requireTTY("enter SSH key passphrase"); err != nil {
				return err
			}
			passphrase, err = promptPassword("Key passphrase")
			if err != nil {
				return err
			}
		}
		keySigner, err = setup.ParseKeyBytes(keyBytes, passphrase)
		if err != nil {
			return fmt.Errorf("unlock SSH private key: %w", err)
		}
		fmt.Println("Verifying SSH key login...")
		activeClient, err = setup.DialKey(ctx, hostname, port, user, keySigner, knownHostsPath, opts.fingerprint, confirmHostKey)
		if err != nil {
			return fmt.Errorf("SSH key login failed: %w", err)
		}
	} else {
		if err = requireTTY("enter SSH password"); err != nil {
			return err
		}
		password, err = promptPassword("Password")
		if err != nil {
			return err
		}
		fmt.Println("Verifying login...")
		activeClient, err = setup.DialPassword(ctx, hostname, port, user, password, knownHostsPath, opts.fingerprint, confirmHostKey)
		if err != nil {
			return fmt.Errorf("SSH login failed: %w", err)
		}
	}
	defer func() { _ = activeClient.Close() }()

	remoteHome, pathChecks, err := setup.VerifyRemotePaths(ctx, activeClient, rawPaths, alias, user)
	if err != nil {
		return err
	}
	finalPaths := make([]string, 0, len(pathChecks))
	for _, pc := range pathChecks {
		selected := pc.Resolved
		if pc.HasPlaceholder {
			if pc.PlaceholderMismatch {
				if err = requireTTY(fmt.Sprintf("confirm real path for %s", pc.Original)); err != nil {
					return err
				}
				ans, readErr := promptLine(in, fmt.Sprintf("%s resolves to %s. Enter the path to save", pc.Expanded, pc.Resolved), pc.Resolved)
				if readErr != nil {
					return readErr
				}
				selected = ans
			} else {
				selected = pc.Original
			}
		}
		checkPath := pc.Resolved
		if !pc.HasPlaceholder || pc.PlaceholderMismatch {
			checkPath = selected
		}
		if isBroadPath(checkPath, remoteHome) {
			if err = requireTTY(fmt.Sprintf("confirm broad allowed path %s", checkPath)); err != nil {
				return err
			}
			ans, readErr := promptLine(in, fmt.Sprintf("Warning: %s is a broad or home directory. Allow everything under it? [y/N]", checkPath), "n")
			if readErr != nil {
				return readErr
			}
			if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
				return fmt.Errorf("aborted: path %q was not confirmed", checkPath)
			}
		}
		finalPaths = append(finalPaths, selected)
	}

	hostCfg := config.HostConfig{
		Hostname:     hostname,
		Port:         port,
		User:         user,
		KnownHosts:   "~/.ssh/known_hosts",
		AllowedPaths: finalPaths,
		AllowedUnits: units,
	}
	if hasPrev {
		hostCfg.AllowedUsers = append([]string(nil), prevRaw.AllowedUsers...)
		if authMode == "key" && prevRaw.UseAgent {
			hostCfg.UseAgent = true
		}
	}
	if err = config.ValidateHostEntry(alias, hostCfg); err != nil {
		return err
	}

	var (
		installedVaultKey bool
		installedSigner   ssh.Signer
		installedBlob     string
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
			_ = store.SetKind(alias, user, savedKind, prevSecretVal)
		} else {
			_ = store.DeleteKind(alias, user, savedKind)
		}
	}

	switch authMode {
	case "vault":
		if existing, getErr := store.GetKind(alias, user, vault.KindPassword); getErr == nil {
			hadPrevSecret = true
			prevSecretVal = existing
		}
		if err = store.SetKind(alias, user, vault.KindPassword, password); err != nil {
			return fmt.Errorf("save password to OS vault: %w", err)
		}
		savedKind = vault.KindPassword
		savedSecret = true
		hostCfg.UseKeyring = true

	case "ssh":
		if err = requireTTY("confirm adding a restricted SSH key to authorized_keys"); err != nil {
			return err
		}
		ans, readErr := promptLine(in, fmt.Sprintf("This will add a restricted rLog public key to %s@%s:~/.ssh/authorized_keys. Continue? [y/N]", user, hostname), "n")
		if readErr != nil {
			return readErr
		}
		if a := strings.ToLower(strings.TrimSpace(ans)); a != "y" && a != "yes" {
			fmt.Println("Cancelled.")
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
		if err = store.SetKind(alias, user, vault.KindSSHKey, string(privPEM)); err != nil {
			return fmt.Errorf("save SSH private key to OS vault: %w", err)
		}
		savedKind = vault.KindSSHKey
		savedSecret = true
		if err = setup.InstallVaultPublicKey(ctx, activeClient, hostname, port, user, signer, restrictedLine, keyBlob, knownHostsPath); err != nil {
			restoreSavedSecret()
			return err
		}
		fmt.Printf("Installed restricted SSH key (%s)\n", label)
		installedVaultKey = true
		installedSigner = signer
		installedBlob = keyBlob
		hostCfg.UseVaultKey = true

	case "key":
		hostCfg.KeyPath = opts.keyPath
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
		}
	}

	if err = config.UpsertHost(cfgPath, alias, hostCfg); err != nil {
		restoreSavedSecret()
		if installedVaultKey {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if rbErr := setup.RemovePublicKey(rbCtx, hostname, port, user, installedSigner, installedBlob, knownHostsPath); rbErr != nil {
				fmt.Fprintf(os.Stderr, "warning: could not roll back installed SSH key on server: %v\n", rbErr)
			}
			rbCancel()
		}
		return err
	}

	if hasPrev {
		cleanupPreviousLogin(ctx, cfgPath, alias, prevResolved, hostCfg, prevVaultKeyPEM, store)
	}

	fmt.Printf("Saved host %q to %s\n", alias, cfgPath)
	return nil
}

func isLegacySharedKey(keyPath string) bool {
	if keyPath == "" {
		return false
	}
	return filepath.Base(expandHomePath(keyPath)) == "rlog_ed25519"
}

func cleanupPreviousLogin(ctx context.Context, cfgPath, alias string, prev, next config.HostConfig, prevVaultKeyPEM string, store vault.Store) {
	if prev.User == "" {
		return
	}
	allHosts := loadAllHosts(cfgPath)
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
				if rmErr := setup.RemovePublicKey(ctx, prev.Hostname, prevPort, prev.User, signer, blob, prevKnownHosts); rmErr != nil {
					fmt.Fprintf(os.Stderr, "warning: could not remove previous SSH key from server: %v\n", rmErr)
				}
			}
		}
		if !next.UseVaultKey || !sameUser {
			_ = store.DeleteKind(alias, prev.User, vault.KindSSHKey)
		}
	}
	if isLegacySharedKey(prev.KeyPath) && (!isLegacySharedKey(next.KeyPath) || !sameUser || prev.Hostname != next.Hostname || prevPort != next.Port) {
		if !otherHostSharesTarget(allHosts, alias, prev.Hostname, prevPort, prev.User) {
			prevCopy := prev
			prevCopy.Port = prevPort
			prevCopy.KnownHosts = prevKnownHosts
			removeLegacyKeyFromServer(ctx, prevCopy)
		}
	}
	if prev.UseKeyring && (!next.UseKeyring || !sameUser) {
		_ = store.DeleteKind(alias, prev.User, vault.KindPassword)
	}
	if prev.KeyPath != "" && (expandHomePath(next.KeyPath) != expandHomePath(prev.KeyPath) || !sameUser) {
		_ = store.DeleteKind(alias, prev.User, vault.KindPassphrase)
	}
}

func runRemoveServer(ctx context.Context, explicitCfgPath, alias string, force bool, store vault.Store) error {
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

	knownHosts := expandHomePath(target.KnownHosts)
	if knownHosts == "" {
		knownHosts = expandHomePath("~/.ssh/known_hosts")
	}

	if target.UseVaultKey {
		privPEM, getErr := store.GetKind(alias, target.User, vault.KindSSHKey)
		if getErr != nil && !errors.Is(getErr, vault.ErrNotFound) {
			if !force {
				return fmt.Errorf("read SSH key from OS vault: %w", getErr)
			}
			fmt.Fprintf(os.Stderr, "warning: could not read SSH key from OS vault (%v); skipped remote key removal for %s@%s:%d (key label rlog:%s@*)\n", getErr, target.User, target.Hostname, target.Port, alias)
		} else if getErr == nil {
			signer, blob, parseErr := setup.PublicKeyBlobFromPEM([]byte(privPEM))
			if parseErr != nil {
				if !force {
					return fmt.Errorf("parse SSH key from OS vault: %w", parseErr)
				}
				fmt.Fprintf(os.Stderr, "warning: could not parse SSH key from OS vault (%v); skipped remote key removal for %s@%s:%d (key label rlog:%s@*)\n", parseErr, target.User, target.Hostname, target.Port, alias)
			} else if rmErr := setup.RemovePublicKey(ctx, target.Hostname, target.Port, target.User, signer, blob, knownHosts); rmErr != nil {
				if !force {
					return fmt.Errorf("could not remove SSH key from server (%w); host was kept because the key may still be active (use --force to remove only the local copy)", rmErr)
				}
				fmt.Fprintf(os.Stderr, "warning: skipped remote key removal for %s@%s:%d (key label rlog:%s@*)\n", target.User, target.Hostname, target.Port, alias)
			}
		}
	} else if isLegacySharedKey(target.KeyPath) && !otherHostSharesTarget(cfg.Hosts, alias, target.Hostname, target.Port, target.User) {
		if rmErr := removeLegacyKeyFromServerErr(ctx, target); rmErr != nil {
			if !force {
				return fmt.Errorf("could not remove SSH key from server (%w); host was kept because the key may still be active (use --force to remove only the local copy)", rmErr)
			}
			fmt.Fprintf(os.Stderr, "warning: skipped remote key removal for %s@%s:%d (legacy key %s)\n", target.User, target.Hostname, target.Port, target.KeyPath)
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
		if target.KeyPath != "" && store.Available() == nil {
			kindsToDelete = append(kindsToDelete, vault.KindPassphrase)
		}
		for _, kind := range kindsToDelete {
			if delErr := store.DeleteKind(alias, target.User, kind); delErr != nil && !errors.Is(delErr, vault.ErrNotFound) {
				if !force {
					return fmt.Errorf("delete %s from OS vault: %w", kind, delErr)
				}
				fmt.Fprintf(os.Stderr, "warning: could not delete %s from OS vault: %v\n", kind, delErr)
			}
		}
	}

	if _, err = config.RemoveHost(cfgPath, alias); err != nil {
		return err
	}

	if isLegacySharedKey(target.KeyPath) {
		expanded := expandHomePath(target.KeyPath)
		stillUsed := false
		for name, h := range cfg.Hosts {
			if name != alias && expandHomePath(h.KeyPath) == expanded {
				stillUsed = true
				break
			}
		}
		if !stillUsed {
			_ = os.Remove(expanded)
			_ = os.Remove(expanded + ".pub")
		}
	}

	fmt.Printf("Removed host %q from %s\n", alias, cfgPath)
	fmt.Println("Restart your AI app if rlog MCP is running so it reloads the host list.")
	return nil
}

func loadAllHosts(cfgPath string) map[string]config.HostConfig {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil
	}
	return cfg.Hosts
}

func otherHostSharesTarget(hosts map[string]config.HostConfig, excludeAlias, hostname string, port int, user string) bool {
	for name, h := range hosts {
		if name == excludeAlias {
			continue
		}
		if isLegacySharedKey(h.KeyPath) && h.Hostname == hostname && h.Port == port && h.User == user {
			return true
		}
	}
	return false
}

func removeLegacyKeyFromServer(ctx context.Context, target config.HostConfig) {
	if err := removeLegacyKeyFromServerErr(ctx, target); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not remove legacy SSH key from server: %v\n", err)
	}
}

func removeLegacyKeyFromServerErr(ctx context.Context, target config.HostConfig) error {
	keyFile := expandHomePath(target.KeyPath)
	// #nosec G304 -- operator legacy key path.
	privPEM, err := os.ReadFile(keyFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	signer, blob, err := setup.PublicKeyBlobFromPEM(privPEM)
	if err != nil {
		return err
	}
	knownHosts := expandHomePath(target.KnownHosts)
	if knownHosts == "" {
		knownHosts = expandHomePath("~/.ssh/known_hosts")
	}
	return setup.RemovePublicKey(ctx, target.Hostname, target.Port, target.User, signer, blob, knownHosts)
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

func promptLine(r *bufio.Reader, label, def string) (string, error) {
	if def != "" {
		fmt.Printf("%s [%s]: ", label, def)
	} else {
		fmt.Printf("%s: ", label)
	}
	line, err := r.ReadString('\n')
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

func printResult(res reader.ReadResult, jsonOut bool, maxBytes int64) error {
	if jsonOut {
		return writeJSON(res)
	}
	fmt.Print(res.Content)
	if res.Truncated {
		fmt.Printf("\n[rlog: output truncated at %d bytes]\n", maxBytes)
	}
	return nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
