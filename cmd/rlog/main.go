package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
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
		return &reader.Reader{
			Cfg:             cfg,
			Runner:          sshclient.NewDispatcher(cfg.Defaults.ConnectTimeout, vault.KeyringStore{}),
			Redactor:        red,
			Audit:           audit.New(cfg.Defaults.AuditLog),
			Mode:            mode,
			TimeoutOverride: opts.timeout,
		}, nil
	}

	var initForce bool
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create a starter config.yaml file in your OS config directory",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(_ *cobra.Command, _ []string) error {
			cfgPath, err := config.ResolvePath(opts.configPath)
			if err != nil {
				return err
			}
			if err = setup.InitConfig(cfgPath, initForce); err != nil {
				return err
			}
			fmt.Printf("Created %s\nNext: run \"rlog add\" to onboard a server.\n", cfgPath)
			return nil
		},
	}
	initCmd.Flags().BoolVar(&initForce, "force", false, "Overwrite existing config.yaml")
	root.AddCommand(initCmd)

	var addAuth string
	addCmd := &cobra.Command{
		Use:   "add",
		Short: "Interactively add a server (auto-installs SSH key by default or stores password in OS vault)",
		Args:  wrapArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runAddServer(cmd.Context(), opts.configPath, addAuth)
		},
	}
	addCmd.Flags().StringVar(&addAuth, "auth", "ssh", "Authentication method: ssh (default) or vault (OS credential store)")
	root.AddCommand(addCmd)

	root.AddCommand(&cobra.Command{
		Use:   "remove <host>",
		Short: "Remove a host from config.yaml (and delete its OS vault credential if present)",
		Args:  wrapArgs(cobra.ExactArgs(1)),
		RunE: func(_ *cobra.Command, args []string) error {
			cfgPath, err := config.ResolvePath(opts.configPath)
			if err != nil {
				return err
			}
			removed, err := config.RemoveHost(cfgPath, args[0])
			if err != nil {
				return err
			}
			if removed.UseKeyring && removed.User != "" {
				if delErr := (vault.KeyringStore{}).Delete(args[0], removed.User); delErr != nil && !errors.Is(delErr, vault.ErrNotFound) {
					fmt.Fprintf(os.Stderr, "warning: could not delete OS vault entry: %v\n", delErr)
				}
			}
			fmt.Printf("Removed host %q from %s\n", args[0], cfgPath)
			return nil
		},
	})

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
				fmt.Printf("%s (not created yet — run \"rlog add\" or \"rlog init\")\n", cfgPath)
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

	var grepIgnoreCase, grepFixed bool
	var grepContext, grepMaxMatches int
	grepCmd := &cobra.Command{
		Use:   "grep <host> <path> <pattern>",
		Short: "Search a remote log file (.gz uses zgrep automatically)",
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
	grepCmd.Flags().BoolVarP(&grepIgnoreCase, "ignore-case", "i", false, "Case-insensitive match")
	grepCmd.Flags().BoolVarP(&grepFixed, "fixed-strings", "F", false, "Treat pattern as literal text")
	grepCmd.Flags().IntVarP(&grepContext, "context", "C", 0, "Context lines around each match (max 5)")
	grepCmd.Flags().IntVarP(&grepMaxMatches, "max-matches", "m", 50, "Maximum matching lines")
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

func runAddServer(ctx context.Context, explicitCfgPath string, authMode string) error {
	authMode = strings.ToLower(strings.TrimSpace(authMode))
	if authMode != "ssh" && authMode != "vault" {
		return &config.ConfigError{Msg: fmt.Sprintf("invalid --auth mode %q (use 'ssh' or 'vault')", authMode)}
	}

	cfgPath, err := config.ResolvePath(explicitCfgPath)
	if err != nil {
		return err
	}

	in := bufio.NewReader(os.Stdin)
	alias, err := promptLine(in, "Server alias (e.g. prod-api)", "")
	if err != nil {
		return err
	}
	var prevHost config.HostConfig
	hasPrev := false
	if config.HostExists(cfgPath, alias) {
		if existingCfg, loadErr := config.Load(cfgPath); loadErr == nil {
			if ph, ok := existingCfg.Hosts[alias]; ok {
				prevHost = ph
				hasPrev = true
			}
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

	hostname, err := promptLine(in, "Host (IP or domain)", "")
	if err != nil {
		return err
	}
	portStr, err := promptLine(in, "Port", "22")
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return &config.ConfigError{Msg: fmt.Sprintf("invalid port %q", portStr)}
	}
	user, err := promptLine(in, "Username", "")
	if err != nil {
		return err
	}
	pathsRaw, err := promptLine(in, "Allowed log paths (comma-separated)", "/var/log")
	if err != nil {
		return err
	}
	unitsRaw, err := promptLine(in, "Allowed systemd units (comma-separated, optional)", "")
	if err != nil {
		return err
	}

	hostCfg := config.HostConfig{
		Hostname:     hostname,
		Port:         port,
		User:         user,
		KnownHosts:   "~/.ssh/known_hosts",
		AllowedPaths: splitCSV(pathsRaw),
		AllowedUnits: splitCSV(unitsRaw),
	}

	// Validate before prompting for password, touching SSH, or saving to OS vault.
	if err = config.ValidateHostEntry(alias, hostCfg); err != nil {
		return err
	}

	password, err := promptPassword("Password")
	if err != nil {
		return err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	knownHostsPath := filepath.Join(home, ".ssh", "known_hosts")

	confirmFn := func(host, fingerprint string) (bool, error) {
		ans, readErr := promptLine(in, fmt.Sprintf("Unknown host %s (%s). Trust and save to known_hosts? [y/N]", host, fingerprint), "n")
		if readErr != nil {
			return false, readErr
		}
		ans = strings.ToLower(strings.TrimSpace(ans))
		return ans == "y" || ans == "yes", nil
	}

	if authMode == "ssh" {
		keyPath := filepath.Join(home, ".ssh", "rlog_ed25519")
		var pubLine string
		var created bool
		pubLine, created, err = setup.EnsureEd25519Key(keyPath)
		if err != nil {
			return err
		}
		if created {
			fmt.Printf("Generated SSH key pair at %s\n", keyPath)
		}
		fmt.Println("Installing public key and verifying key-only login...")
		if err = setup.InstallPublicKey(ctx, hostname, port, user, password, keyPath, pubLine, knownHostsPath, confirmFn); err != nil {
			return err
		}
		hostCfg.KeyPath = "~/.ssh/rlog_ed25519"
		hostCfg.UseAgent = true
	} else {
		fmt.Println("Verifying login and storing password in OS credential vault...")
		if err = setup.VerifyVaultLogin(ctx, hostname, port, user, password, knownHostsPath, confirmFn); err != nil {
			return err
		}
		if err = (vault.KeyringStore{}).Set(alias, user, password); err != nil {
			return fmt.Errorf("save credential to OS vault: %w", err)
		}
		hostCfg.UseKeyring = true
	}

	if err = config.UpsertHost(cfgPath, alias, hostCfg); err != nil {
		if hostCfg.UseKeyring {
			_ = (vault.KeyringStore{}).Delete(alias, user)
		}
		return err
	}
	if hasPrev && prevHost.UseKeyring && (!hostCfg.UseKeyring || prevHost.User != user) && prevHost.User != "" {
		_ = (vault.KeyringStore{}).Delete(alias, prevHost.User)
	}
	fmt.Printf("Saved host %q to %s\n", alias, cfgPath)
	return nil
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
