package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"rlog/internal/audit"
	"rlog/internal/config"
	mcpserver "rlog/internal/mcp"
	"rlog/internal/policy"
	"rlog/internal/reader"
	"rlog/internal/redact"
	"rlog/internal/sshclient"
)

const (
	exitOK     = 0
	exitError  = 1
	exitPolicy = 2
)

type globalOpts struct {
	configPath string
	jsonOut    bool
	timeout    time.Duration
}

func main() {
	os.Exit(run())
}

func run() int {
	var opts globalOpts

	root := &cobra.Command{
		Use:           "rlog",
		Short:         "Read-only remote log inspection CLI and MCP server over SSH",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&opts.configPath, "config", "", "Path to YAML config file (overrides RLOG_CONFIG)")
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
			Runner:          sshclient.NewDispatcher(cfg.Defaults.ConnectTimeout),
			Redactor:        red,
			Audit:           audit.New(cfg.Defaults.AuditLog),
			Mode:            mode,
			TimeoutOverride: opts.timeout,
		}, nil
	}

	root.AddCommand(&cobra.Command{
		Use:   "hosts",
		Short: "List configured allowlisted hosts, paths, and systemd units",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			hosts := r.Hosts()
			if opts.jsonOut {
				return writeJSON(hosts)
			}
			for _, h := range hosts {
				fmt.Printf("%s\n", h.Name)
				fmt.Printf("  paths: %v\n", h.AllowedPaths)
				if len(h.AllowedUnits) > 0 {
					fmt.Printf("  units: %v\n", h.AllowedUnits)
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
		Args:  cobra.RangeArgs(1, 2),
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
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Tail(cmd.Context(), reader.TailRequest{
				Host:  args[0],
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
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Head(cmd.Context(), reader.HeadRequest{
				Host:  args[0],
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
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Read(cmd.Context(), reader.ReadRequest{
				Host:  args[0],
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
	readCmd.Flags().IntVar(&readStart, "start", 0, "1-indexed start line (required)")
	readCmd.Flags().IntVar(&readEnd, "end", 0, "1-indexed inclusive end line")
	_ = readCmd.MarkFlagRequired("start")
	root.AddCommand(readCmd)

	var grepIgnoreCase, grepFixed bool
	var grepContext, grepMaxMatches int
	grepCmd := &cobra.Command{
		Use:   "grep <host> <path> <pattern>",
		Short: "Search a remote log file (.gz uses zgrep automatically)",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Grep(cmd.Context(), reader.GrepRequest{
				Host:         args[0],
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
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Journal(cmd.Context(), reader.JournalRequest{
				Host:     args[0],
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
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.Status(cmd.Context(), reader.StatusRequest{
				Host: args[0],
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
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			r, err := loadReader("cli")
			if err != nil {
				return err
			}
			res, err := r.ServiceStatus(cmd.Context(), reader.ServiceStatusRequest{
				Host: args[0],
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
		Args:  cobra.NoArgs,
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
		if config.IsConfigError(err) || policy.IsPolicyError(err) {
			return exitPolicy
		}
		return exitError
	}
	return exitOK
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
