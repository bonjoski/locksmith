package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/agent"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

type agentSocketStatus struct {
	SocketPath string `json:"socket_path"`
	Exists     bool   `json:"exists"`
	Reachable  bool   `json:"reachable"`
	Stale      bool   `json:"stale"`
	Unsafe     bool   `json:"unsafe,omitempty"`
	Detail     string `json:"detail"`
}

func resolveAgentSocketPath(override string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		return filepath.Clean(s), nil
	}
	return agent.DefaultSocketPath()
}

func agentCmdContext(cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Context() != nil {
		return cmd.Context()
	}
	return context.Background()
}

func inspectAgentSocket(ctx context.Context, sockPath string) (agentSocketStatus, error) {
	st := agentSocketStatus{SocketPath: sockPath}
	parent := filepath.Dir(sockPath)
	if pfi, pErr := os.Lstat(parent); pErr == nil {
		if pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
			st.Unsafe = true
			st.Detail = fmt.Sprintf("parent directory %s is a symlink or non-directory", parent)
			return st, errors.New(st.Detail)
		}
		if oErr := verifySocketOwner(pfi, parent); oErr != nil {
			st.Unsafe = true
			st.Detail = oErr.Error()
			return st, oErr
		}
		if pErr := verifySocketPerms(pfi, "parent directory "+parent, 0700); pErr != nil {
			st.Unsafe = true
			st.Detail = pErr.Error()
			return st, pErr
		}
	}

	fi, lErr := os.Lstat(sockPath)
	if os.IsNotExist(lErr) {
		st.Detail = "agent socket does not exist (stopped)"
		return st, nil
	}
	if lErr != nil {
		st.Unsafe = true
		st.Detail = fmt.Sprintf("cannot lstat agent socket: %v", lErr)
		return st, lErr
	}
	st.Exists = true
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		st.Unsafe = true
		st.Detail = fmt.Sprintf("refusing symlink or non-socket at %s", sockPath)
		return st, errors.New(st.Detail)
	}
	if oErr := verifySocketOwner(fi, sockPath); oErr != nil {
		st.Unsafe = true
		st.Detail = oErr.Error()
		return st, oErr
	}
	if pErr := verifySocketPerms(fi, "socket "+sockPath, 0600); pErr != nil {
		st.Unsafe = true
		st.Detail = pErr.Error()
		return st, pErr
	}

	dialer := &net.Dialer{Timeout: 500 * time.Millisecond}
	conn, dErr := dialer.DialContext(ctx, "unix", sockPath)
	if dErr != nil {
		st.Stale = true
		st.Detail = fmt.Sprintf("stale socket (dial failed: %v)", dErr)
		return st, nil
	}
	_ = conn.Close()
	st.Reachable = true
	st.Detail = "SSH agent listening"
	return st, nil
}

func safeRemoveAgentSocket(sockPath string) error {
	if err := verifySocketRemovalSupported(); err != nil {
		return err
	}
	parent := filepath.Dir(sockPath)
	base := filepath.Base(sockPath)
	pfi, pErr := os.Lstat(parent)
	if pErr != nil || pfi.Mode()&os.ModeSymlink != 0 || !pfi.IsDir() {
		return fmt.Errorf("unsafe agent socket directory %s", parent)
	}
	if err := verifySocketPerms(pfi, parent, 0700); err != nil {
		return fmt.Errorf("unsafe agent socket directory %s: %w", parent, err)
	}
	if err := verifySocketOwner(pfi, parent); err != nil {
		return err
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	rfi, rErr := root.Stat(".")
	if rErr != nil || !os.SameFile(pfi, rfi) {
		return fmt.Errorf("unsafe agent socket directory %s changed during open", parent)
	}
	fi, lErr := root.Lstat(base)
	if lErr != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing unsafe non-socket or symlink removal at %s", sockPath)
	}
	if err := verifySocketPerms(fi, sockPath, 0600); err != nil {
		return fmt.Errorf("refusing socket removal due to loose permissions at %s: %w", sockPath, err)
	}
	if err := verifySocketOwner(fi, sockPath); err != nil {
		return err
	}
	return root.Remove(base)
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func newAgentStatusCmd(app *App, opts *agentOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "[Agent-Safe: Opaque] Inspect SSH agent socket reachability (read-only)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sockPath, err := resolveAgentSocketPath(opts.socketPath)
			if err != nil {
				return err
			}
			st, inspectErr := inspectAgentSocket(agentCmdContext(cmd), sockPath)
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(st); err != nil {
					return err
				}
			} else if !app.Quiet {
				state := "STOPPED"
				if st.Reachable {
					state = "RUNNING"
				} else if st.Unsafe {
					state = "UNSAFE"
				} else if st.Stale {
					state = "STALE"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "SSH Agent:  %s\nSocket:     %s\nDetail:     %s\n", state, st.SocketPath, st.Detail)
			}
			if inspectErr != nil {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_UNSAFE_AGENT_SOCKET",
					Summary:        st.Detail,
					RemediationCmd: fmt.Sprintf("rm -f %s", shellSingleQuote(sockPath)),
					WhyOneLiner:    "Refusing symlinked or untrusted SSH agent socket path.",
					ExitCode:       2,
					Rendered:       app.JSONOutput,
				}
			}
			return nil
		},
	}
}

func newAgentHealthCmd(app *App, opts *agentOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "health",
		Short: "[Agent-Safe: Opaque] Probe SSH agent socket health (exits non-zero if unreachable)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sockPath, err := resolveAgentSocketPath(opts.socketPath)
			if err != nil {
				return err
			}
			st, inspectErr := inspectAgentSocket(agentCmdContext(cmd), sockPath)
			if inspectErr != nil && st.Detail == "" {
				st.Detail = inspectErr.Error()
			}
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(st); err != nil {
					return err
				}
			} else if !app.Quiet {
				state := "UNHEALTHY"
				if st.Reachable {
					state = "HEALTHY"
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s (%s)\n", state, st.SocketPath, st.Detail)
			}
			if inspectErr != nil {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_UNSAFE_AGENT_SOCKET",
					Summary:        st.Detail,
					RemediationCmd: fmt.Sprintf("rm -f %s", shellSingleQuote(sockPath)),
					WhyOneLiner:    "Refusing symlinked or untrusted SSH agent socket path.",
					ExitCode:       2,
					Rendered:       app.JSONOutput,
				}
			}
			if !st.Reachable {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_AGENT_UNREACHABLE",
					Summary:        fmt.Sprintf("Locksmith SSH agent is not healthy at %s: %s", st.SocketPath, st.Detail),
					RemediationCmd: "locksmith agent start",
					WhyOneLiner:    "Start the SSH agent or clean stale sockets with `locksmith agent gc`.",
					ExitCode:       1,
					Rendered:       app.JSONOutput,
				}
			}
			return nil
		},
	}
}

func newAgentEnvCmd(app *App, opts *agentOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "env",
		Short: "[Agent-Safe: Opaque] Print shell-safe SSH_AUTH_SOCK export for the Locksmith SSH agent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sockPath, err := resolveAgentSocketPath(opts.socketPath)
			if err != nil {
				return err
			}
			st, inspectErr := inspectAgentSocket(agentCmdContext(cmd), sockPath)
			if inspectErr != nil {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_UNSAFE_AGENT_SOCKET",
					Summary:        st.Detail,
					RemediationCmd: fmt.Sprintf("rm -f %s", shellSingleQuote(sockPath)),
					WhyOneLiner:    "Refusing symlinked or untrusted SSH agent socket path.",
					ExitCode:       2,
				}
			}
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"ssh_auth_sock": st.SocketPath,
					"exists":        st.Exists,
					"reachable":     st.Reachable,
				})
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "export SSH_AUTH_SOCK=%s\n", shellSingleQuote(st.SocketPath))
			return nil
		},
	}
}

func newAgentStopCmd(app *App, opts *agentOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "stop",
		Short: "[Agent-Safe: Opaque] Check or stop the Locksmith SSH agent listener",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sockPath, err := resolveAgentSocketPath(opts.socketPath)
			if err != nil {
				return err
			}
			st, inspectErr := inspectAgentSocket(agentCmdContext(cmd), sockPath)
			if inspectErr != nil {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_UNSAFE_AGENT_SOCKET",
					Summary:        st.Detail,
					RemediationCmd: fmt.Sprintf("rm -f %s", shellSingleQuote(sockPath)),
					WhyOneLiner:    "Refusing symlinked or untrusted SSH agent socket path.",
					ExitCode:       2,
				}
			}
			if !st.Exists {
				if app.JSONOutput {
					return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
						"socket_path": sockPath,
						"stopped":     false,
						"reachable":   false,
						"detail":      "SSH agent is not running",
					})
				}
				if !app.Quiet {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Locksmith SSH agent is not running at %s\n", sockPath)
				}
				return nil
			}
			if st.Stale {
				if rErr := safeRemoveAgentSocket(sockPath); rErr != nil {
					return rErr
				}
				if app.JSONOutput {
					return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
						"socket_path": sockPath,
						"stopped":     true,
						"reachable":   false,
						"detail":      "Removed stale dead SSH agent socket",
					})
				}
				if !app.Quiet {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed stale dead SSH agent socket at %s\n", sockPath)
				}
				return nil
			}
			if app.JSONOutput {
				if err := json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"socket_path": sockPath,
					"stopped":     false,
					"reachable":   true,
					"detail":      "Foreground SSH agent active; terminate owning agent process (Ctrl-C/SIGTERM)",
				}); err != nil {
					return err
				}
			}
			return &ux.FixForwardError{
				Tool:           "locksmith",
				Code:           "LOCKSMITH_AGENT_FOREGROUND_ONLY",
				Summary:        fmt.Sprintf("Active SSH agent on %s runs in foreground without shutdown RPC", sockPath),
				RemediationCmd: "pkill -INT -f 'locksmith agent start'",
				WhyOneLiner:    "Terminate the foreground `locksmith agent start` process (it cleans up the socket automatically).",
				ExitCode:       1,
				Rendered:       app.JSONOutput,
			}
		},
	}
}

func newAgentGCCmd(app *App, opts *agentOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "gc",
		Short: "[Agent-Safe: Opaque] Safely remove a verified stale SSH agent Unix socket",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			sockPath, err := resolveAgentSocketPath(opts.socketPath)
			if err != nil {
				return err
			}
			st, inspectErr := inspectAgentSocket(agentCmdContext(cmd), sockPath)
			if inspectErr != nil {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_UNSAFE_AGENT_SOCKET",
					Summary:        st.Detail,
					RemediationCmd: fmt.Sprintf("rm -f %s", shellSingleQuote(sockPath)),
					WhyOneLiner:    "GC refuses symlinks, non-socket files, or mismatched UID ownership.",
					ExitCode:       2,
				}
			}
			removed := false
			reason := st.Detail
			if st.Stale && !st.Reachable {
				if rErr := safeRemoveAgentSocket(sockPath); rErr != nil {
					return rErr
				}
				removed = true
				reason = "removed stale unreferenced Unix socket"
			}
			if app.JSONOutput {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"socket_path": sockPath,
					"removed":     removed,
					"reason":      reason,
				})
			}
			if !app.Quiet {
				if removed {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed stale SSH agent socket: %s\n", sockPath)
				} else {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Skipped agent gc for %s: %s\n", sockPath, reason)
				}
			}
			return nil
		},
	}
}
