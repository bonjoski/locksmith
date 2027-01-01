package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

type daemonOptions struct {
	socketPath    string
	defaultTTL    time.Duration
	watchInterval time.Duration
	headless      bool
	logFormat     string
	logLevel      string
}

func runDaemonServer(app *App, opts *daemonOptions, cmd *cobra.Command) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	sock := opts.socketPath
	if sock == "" {
		sock = locksmith.DefaultSocketPath()
	}

	if app.Locksmith != nil {
		app.Locksmith.Options.DisableAudit = true
		if opts.headless {
			app.Locksmith.Options.RequireBiometrics = false
		}
	}

	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return newInvalidPolicyFixForward(envErr)
	}

	lmOpts := locksmith.LeaseManagerOptions{
		DefaultTTL:    opts.defaultTTL,
		MaxTTL:        1 * time.Hour,
		WatchInterval: opts.watchInterval,
	}
	if epvpActive {
		lmOpts.SecretNameChecker = makeSecretPolicyChecker(epvpPol)
		if maxSec := epvpPol.MaxLeaseSeconds(3600); maxSec > 0 {
			lmOpts.MaxTTL = time.Duration(maxSec) * time.Second
		}
		if lmOpts.DefaultTTL > lmOpts.MaxTTL {
			lmOpts.DefaultTTL = lmOpts.MaxTTL
		}
	}

	lm := locksmith.NewLeaseManager(app.Locksmith, lmOpts)
	server := locksmith.NewDaemonServer(lm, sock)

	if !app.Quiet {
		fmt.Fprintf(cmd.OutOrStdout(), "Locksmith Ephemeral Lease Daemon listening on UNIX socket: %s\n", sock)
		fmt.Fprintf(cmd.OutOrStdout(), "Default Lease TTL: %v | Process Watch Interval: %v | Headless: %v\n", opts.defaultTTL, opts.watchInterval, opts.headless)
	}

	return server.ListenAndServe(ctx)
}

func newDaemonCmd(app *App) *cobra.Command {
	opts := &daemonOptions{}
	cmd := &cobra.Command{
		Use:     "daemon",
		GroupID: GroupIdentity,
		Short:   "[Agent-Safe: Opaque] Manage the resident Locksmith Ephemeral Lease Manager daemon (start|status|health|stop|gc)",
		Long: `Starts or manages the Locksmith background IPC daemon on a local UNIX socket.
The daemon manages ephemeral credential leases for Aegisbox, Airlock, and agentic runtimes,
performing non-interactive secret checkouts, SPIFFE workload authorization, process liveness
monitoring, and memory sanitization.

Lifecycle subcommands (100% non-interactive, zero Touch ID prompts):
  locksmith daemon [start]           Start the resident Ephemeral Lease Manager daemon
  locksmith daemon status [--json]   Inspect socket reachability, PID, and active lease TTL
  locksmith daemon health [--json]   Ping the daemon and fail closed if unreachable
  locksmith daemon stop   [--json]   Gracefully stop the resident daemon
  locksmith daemon gc     [--json]   Safely clean up a verified stale 0600 daemon socket`,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if err := configureStderrLogger(opts.logFormat, opts.logLevel, cmd.ErrOrStderr()); err != nil {
				return err
			}
			return app.persistentPreRunE(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDaemonServer(app, opts, cmd)
		},
	}

	cmd.PersistentFlags().StringVar(&opts.socketPath, "socket", "", "Path to UNIX domain socket (defaults to ~/.locksmith/locksmithd.sock)")
	cmd.PersistentFlags().DurationVar(&opts.defaultTTL, "ttl", 5*time.Minute, "Default ephemeral lease TTL")
	cmd.PersistentFlags().DurationVar(&opts.watchInterval, "watch-interval", 500*time.Millisecond, "Process liveness polling interval")
	cmd.PersistentFlags().BoolVar(&opts.headless, "headless", true, "Run in headless mode without interactive biometric prompts for IPC lease requests")
	cmd.PersistentFlags().StringVar(&opts.logFormat, "log-format", "json", "Structured log format on stderr (json or text)")
	cmd.PersistentFlags().StringVar(&opts.logLevel, "log-level", "info", "Minimum log level (debug, info, warn, or error)")

	cmd.AddCommand(
		&cobra.Command{
			Use:   "start",
			Short: "[Agent-Safe] Start the resident Locksmith Ephemeral Lease Manager daemon",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				return runDaemonServer(app, opts, cmd)
			},
		},
		newDaemonStatusCmd(app, opts),
		newDaemonHealthCmd(app, opts),
		newDaemonStopCmd(app, opts),
		newDaemonGCCmd(app, opts),
	)
	return cmd
}

func newDaemonStatusCmd(app *App, opts *daemonOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "[Agent-Safe] Inspect resident daemon reachability and active lease TTL (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			status := locksmith.ProbeLeaseStatus(opts.socketPath)
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(status)
			}
			if app.Quiet {
				return nil
			}
			out := cmd.OutOrStdout()
			state := "STOPPED"
			if status.DaemonReachable {
				state = fmt.Sprintf("RUNNING (PID %d)", status.PID)
			}
			fmt.Fprintf(out, "Daemon:           %s\n", state)
			fmt.Fprintf(out, "Socket:           %s\n", status.SocketPath)
			fmt.Fprintf(out, "Active Lease:     %v (remaining: %ds, burst_remaining: %d)\n",
				status.ActiveLease, status.RemainingSec, status.BurstRemaining)
			return nil
		},
	}
}

func newDaemonHealthCmd(app *App, opts *daemonOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "health",
		Short: "[Agent-Safe] Probe resident daemon socket health (exits non-zero if unreachable)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			res := locksmith.PingDaemon(opts.socketPath)
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					return err
				}
			} else if !app.Quiet {
				state := "UNHEALTHY"
				if res.Healthy {
					state = "HEALTHY"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (%s)\n", state, res.SocketPath, res.Details)
			}
			if !res.Healthy {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_DAEMON_UNREACHABLE",
					Summary:        fmt.Sprintf("Locksmith daemon is not healthy at %s: %s", res.SocketPath, res.Details),
					RemediationCmd: "locksmith daemon",
					WhyOneLiner:    "Start the resident daemon or clean stale sockets with 'locksmith daemon gc'.",
					ExitCode:       1,
					Rendered:       app.JSONOutput,
				}
			}
			return nil
		},
	}
}

func newDaemonStopCmd(app *App, opts *daemonOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "[Agent-Safe] Gracefully stop the resident Locksmith daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sock := opts.socketPath
			if sock == "" {
				sock = locksmith.DefaultSocketPath()
			}
			pid, reachable, err := locksmith.StopDaemon(sock)
			if err != nil {
				return err
			}
			payload := map[string]any{
				"socket_path": sock,
				"stopped":     reachable,
				"pid":         pid,
			}
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(payload)
			}
			if !app.Quiet {
				if reachable {
					fmt.Fprintf(cmd.OutOrStdout(), "Stopped Locksmith daemon (PID %d) on %s\n", pid, sock)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "Locksmith daemon is not running at %s\n", sock)
				}
			}
			return nil
		},
	}
}

func newDaemonGCCmd(app *App, opts *daemonOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "gc",
		Short: "[Agent-Safe] Safely remove a verified stale 0600 daemon socket",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := locksmith.GCDaemonSocket(opts.socketPath)
			if err != nil {
				return err
			}
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			if !app.Quiet {
				if res.Removed {
					fmt.Fprintf(cmd.OutOrStdout(), "Removed stale daemon socket: %s (%s)\n", res.SocketPath, res.Reason)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "Skipped daemon gc for %s: %s\n", res.SocketPath, res.Reason)
				}
			}
			return nil
		},
	}
}
