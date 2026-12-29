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

var (
	daemonSocketPath    string
	daemonDefaultTTL    time.Duration
	daemonWatchInterval time.Duration
	daemonHeadless      bool
)

var daemonCmd = &cobra.Command{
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
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()

		sock := daemonSocketPath
		if sock == "" {
			sock = locksmith.DefaultSocketPath()
		}

		if ls != nil {
			ls.Options.DisableAudit = true
			if daemonHeadless {
				ls.Options.RequireBiometrics = false
			}
		}

		epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
		if envErr != nil {
			return newInvalidPolicyFixForward(envErr)
		}

		lmOpts := locksmith.LeaseManagerOptions{
			DefaultTTL:    daemonDefaultTTL,
			MaxTTL:        1 * time.Hour,
			WatchInterval: daemonWatchInterval,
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

		lm := locksmith.NewLeaseManager(ls, lmOpts)
		server := locksmith.NewDaemonServer(lm, sock)

		if !globalQuiet {
			fmt.Fprintf(cmd.OutOrStdout(), "Locksmith Ephemeral Lease Daemon listening on UNIX socket: %s\n", sock)
			fmt.Fprintf(cmd.OutOrStdout(), "Default Lease TTL: %v | Process Watch Interval: %v | Headless: %v\n", daemonDefaultTTL, daemonWatchInterval, daemonHeadless)
		}

		return server.ListenAndServe(ctx)
	},
}

var daemonStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "[Agent-Safe] Inspect resident daemon reachability and active lease TTL (read-only)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { daemonSocketPath = "" }()

		status := locksmith.ProbeLeaseStatus(daemonSocketPath)
		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			return enc.Encode(status)
		}
		if globalQuiet {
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

var daemonHealthCmd = &cobra.Command{
	Use:   "health",
	Short: "[Agent-Safe] Probe resident daemon socket health (exits non-zero if unreachable)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { daemonSocketPath = "" }()

		res := locksmith.PingDaemon(daemonSocketPath)
		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(res); err != nil {
				return err
			}
		} else if !globalQuiet {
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
				Rendered:       jsonOutput,
			}
		}
		return nil
	},
}

var daemonStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "[Agent-Safe] Gracefully stop the resident Locksmith daemon",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { daemonSocketPath = "" }()

		sock := daemonSocketPath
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
		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			return enc.Encode(payload)
		}
		if !globalQuiet {
			if reachable {
				fmt.Fprintf(cmd.OutOrStdout(), "Stopped Locksmith daemon (PID %d) on %s\n", pid, sock)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Locksmith daemon is not running at %s\n", sock)
			}
		}
		return nil
	},
}

var daemonGCCmd = &cobra.Command{
	Use:   "gc",
	Short: "[Agent-Safe] Safely remove a verified stale 0600 daemon socket",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { daemonSocketPath = "" }()

		res, err := locksmith.GCDaemonSocket(daemonSocketPath)
		if err != nil {
			return err
		}
		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			return enc.Encode(res)
		}
		if !globalQuiet {
			if res.Removed {
				fmt.Fprintf(cmd.OutOrStdout(), "Removed stale daemon socket: %s (%s)\n", res.SocketPath, res.Reason)
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Skipped daemon gc for %s: %s\n", res.SocketPath, res.Reason)
			}
		}
		return nil
	},
}

var daemonStartCmd = &cobra.Command{
	Use:   "start",
	Short: "[Agent-Safe] Start the resident Locksmith Ephemeral Lease Manager daemon",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return daemonCmd.RunE(cmd, args)
	},
}

func init() {
	daemonCmd.PersistentFlags().StringVar(&daemonSocketPath, "socket", "", "Path to UNIX domain socket (defaults to ~/.locksmith/locksmithd.sock)")
	daemonCmd.PersistentFlags().DurationVar(&daemonDefaultTTL, "ttl", 5*time.Minute, "Default ephemeral lease TTL")
	daemonCmd.PersistentFlags().DurationVar(&daemonWatchInterval, "watch-interval", 500*time.Millisecond, "Process liveness polling interval")
	daemonCmd.PersistentFlags().BoolVar(&daemonHeadless, "headless", true, "Run in headless mode without interactive biometric prompts for IPC lease requests")

	daemonCmd.AddCommand(daemonStartCmd)
	daemonCmd.AddCommand(daemonStatusCmd)
	daemonCmd.AddCommand(daemonHealthCmd)
	daemonCmd.AddCommand(daemonStopCmd)
	daemonCmd.AddCommand(daemonGCCmd)
	rootCmd.AddCommand(daemonCmd)
}
