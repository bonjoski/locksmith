package cmd

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/agent"
	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

var (
	agentSocketPath      string
	agentAllowedCallers  []string
	agentNoPeerAuth      bool
	agentMigrateShred    bool
	agentMigrateKeepSrc  bool
	agentPassphraseStdin bool
	agentKeygenEnclave   bool
	agentKeygenType      string
)

var agentCmd = &cobra.Command{
	Use:     "agent",
	GroupID: GroupPlugins,
	Short:   "[Agent-Safe: Opaque] Manage the locksmith SSH/GPG agent (start|add|migrate|keygen|status|health|env|stop|gc)",
}

var agentStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the hardened locksmith SSH agent with peer-caller attestation",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := agent.DefaultAgentConfig()
		if err != nil {
			return err
		}
		if strings.TrimSpace(agentSocketPath) != "" {
			cfg.SocketPath = filepath.Clean(agentSocketPath)
		}
		if len(agentAllowedCallers) > 0 {
			cfg.AllowedCallers = append(cfg.AllowedCallers, agentAllowedCallers...)
		}
		cfg.RequirePeerAuth = !agentNoPeerAuth

		listener, err := agent.ListenSecureUnixSocket(cfg.SocketPath)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, errNetClosed) {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: error closing agent listener: %v\n", closeErr)
			}
			_ = os.Remove(cfg.SocketPath)
		}()

		fmt.Fprintf(cmd.OutOrStdout(), "Locksmith SSH Agent listening on UNIX socket (0600, peer_auth=%v): %s\n", cfg.RequirePeerAuth, cfg.SocketPath)
		fmt.Fprintf(cmd.OutOrStdout(), "To use this agent, run:\n  export SSH_AUTH_SOCK=%s\n", cfg.SocketPath)

		sshAgent := agent.NewLocksmithAgentWithConfig(ls, cfg)
		return sshAgent.Serve(listener)
	},
}

var errNetClosed = errors.New("use of closed network connection")

var agentAddCmd = &cobra.Command{
	Use:   "add <keyname> <path-to-private-key>",
	Short: "Add a private key to the Locksmith vault and register it with the agent",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		rec, err := agent.MigrateKey(ls, args[1], args[0], nil, false)
		if err != nil {
			return fmt.Errorf("failed to add key (for passphrased keys use 'locksmith agent migrate'): %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Successfully added key '%s' to Locksmith agent.\n", rec.Name)
		return nil
	},
}

var agentMigrateCmd = &cobra.Command{
	Use:   "migrate <keyname> <path-to-private-key>",
	Short: "Import an OpenSSH private key into Locksmith and optionally shred the disk copy",
	Long: `Import an existing OpenSSH private key (including passphrase-protected keys) into Locksmith vault custody.

Shredding contract (harmonized with 'locksmith migrate'):
  • Default: retains the source private key on disk (--keep-source=true, --shred=false) to prevent accidental SSH lockout.
  • Pass --shred (or --keep-source=false) to zero-overwrite, sync, and unlink the plaintext private key AFTER read-back vault verification (preserving any .pub file).`,
	Args: cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() {
			agentMigrateShred = false
			agentMigrateKeepSrc = true
			agentPassphraseStdin = false
		}()

		keyName := args[0]
		privPath := args[1]

		shredChanged := cmd.Flags().Changed("shred")
		keepChanged := cmd.Flags().Changed("keep-source")
		if shredChanged && keepChanged && agentMigrateShred && agentMigrateKeepSrc {
			return errors.New("conflicting flags: --shred and --keep-source cannot both be true")
		}
		effectiveShred := agentMigrateShred
		if keepChanged && !agentMigrateKeepSrc {
			effectiveShred = true
		}
		if keepChanged && agentMigrateKeepSrc {
			effectiveShred = false
		}

		var passphrase []byte
		if agentPassphraseStdin {
			reader := bufio.NewReader(cmd.InOrStdin())
			line, err := reader.ReadBytes('\n')
			if err != nil && !errors.Is(err, io.EOF) {
				return fmt.Errorf("failed to read passphrase from stdin: %w", err)
			}
			passphrase = []byte(strings.TrimRight(string(line), "\r\n"))
			slice.ExplicitBzero(line)
			defer slice.ExplicitBzero(passphrase)
		}

		rec, err := agent.MigrateKey(ls, privPath, keyName, passphrase, effectiveShred)
		if err != nil {
			return err
		}

		if effectiveShred {
			fmt.Fprintf(cmd.OutOrStdout(), "Migrated SSH key '%s' into Locksmith vault (read-back verified) and shredded plaintext private key %s (public key preserved).\n", rec.Name, privPath)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "Migrated SSH key '%s' into Locksmith vault (re-run with --shred to wipe %s).\n", rec.Name, privPath)
		}
		return nil
	},
}

func resolveAgentKeygenMode(enclaveChanged, enclaveFlag, typeChanged bool, keyType string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(keyType))
	if normalized == "" {
		if typeChanged {
			return "", errors.New("SSH key type must not be empty (expected enclave, ed25519, or mldsa44-ed25519)")
		}
		if enclaveFlag {
			return agent.KeyTypeEnclave, nil
		}
		return agent.KeyTypeEd25519, nil
	}
	switch normalized {
	case agent.KeyTypeEnclave:
		if enclaveChanged && !enclaveFlag {
			return "", errors.New("conflicting flags: --type=enclave and --enclave=false")
		}
		return agent.KeyTypeEnclave, nil
	case agent.KeyTypeEd25519, ssh.KeyAlgoED25519:
		if enclaveChanged && enclaveFlag {
			return "", errors.New("conflicting flags: --type=ed25519 and --enclave=true")
		}
		return agent.KeyTypeEd25519, nil
	case agent.KeyTypeMLDSA44Ed25519, ssh.KeyAlgoMLDSA44Ed25519:
		if enclaveChanged && enclaveFlag {
			return "", errors.New("conflicting flags: --type=mldsa44-ed25519 and --enclave=true")
		}
		return agent.KeyTypeMLDSA44Ed25519, nil
	default:
		return "", fmt.Errorf("unsupported SSH key type %q (expected enclave, ed25519, or mldsa44-ed25519)", keyType)
	}
}

var agentKeygenCmd = &cobra.Command{
	Use:          "keygen <keyname>",
	Short:        "Generate a Secure Enclave P-256 (default), vault Ed25519, or opt-in ssh-mldsa44-ed25519 SSH key",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() {
			agentKeygenEnclave = true
			agentKeygenType = ""
			if f := cmd.Flags().Lookup("enclave"); f != nil {
				f.Changed = false
			}
			if f := cmd.Flags().Lookup("type"); f != nil {
				f.Changed = false
			}
		}()

		keyName := args[0]
		mode, err := resolveAgentKeygenMode(cmd.Flags().Changed("enclave"), agentKeygenEnclave, cmd.Flags().Changed("type"), agentKeygenType)
		if err != nil {
			return err
		}
		switch mode {
		case agent.KeyTypeEd25519:
			rec, err := agent.GenerateVaultKey(ls, keyName)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Generated biometric vault Ed25519 SSH key '%s' (zero plaintext written to disk).\n%s", rec.Name, rec.PublicKey)
			return nil
		case agent.KeyTypeMLDSA44Ed25519:
			rec, err := agent.GenerateVaultCompositeKey(ls, keyName)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Generated biometric vault composite %s SSH key '%s' (zero plaintext written to disk).\n%s", ssh.KeyAlgoMLDSA44Ed25519, rec.Name, rec.PublicKey)
			return nil
		default:
			rec, err := agent.GenerateEnclaveKey(keyName, globalBiometricReqs, nil)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Generated non-exportable Secure Enclave P-256 SSH key '%s'.\n%s", rec.Name, rec.PublicKey)
			return nil
		}
	},
}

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

func inspectAgentSocket(sockPath string) (agentSocketStatus, error) {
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

	conn, dErr := net.DialTimeout("unix", sockPath, 500*time.Millisecond)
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

var agentStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "[Agent-Safe: Opaque] Inspect SSH agent socket reachability (read-only)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { agentSocketPath = "" }()
		sockPath, err := resolveAgentSocketPath(agentSocketPath)
		if err != nil {
			return err
		}
		st, inspectErr := inspectAgentSocket(sockPath)
		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(st); err != nil {
				return err
			}
		} else if !globalQuiet {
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
				Rendered:       jsonOutput,
			}
		}
		return nil
	},
}

var agentHealthCmd = &cobra.Command{
	Use:   "health",
	Short: "[Agent-Safe: Opaque] Probe SSH agent socket health (exits non-zero if unreachable)",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { agentSocketPath = "" }()
		sockPath, err := resolveAgentSocketPath(agentSocketPath)
		if err != nil {
			return err
		}
		st, inspectErr := inspectAgentSocket(sockPath)
		if inspectErr != nil && st.Detail == "" {
			st.Detail = inspectErr.Error()
		}
		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if err := enc.Encode(st); err != nil {
				return err
			}
		} else if !globalQuiet {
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
				Rendered:       jsonOutput,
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
				Rendered:       jsonOutput,
			}
		}
		return nil
	},
}

var agentEnvCmd = &cobra.Command{
	Use:   "env",
	Short: "[Agent-Safe: Opaque] Print shell-safe SSH_AUTH_SOCK export for the Locksmith SSH agent",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { agentSocketPath = "" }()
		sockPath, err := resolveAgentSocketPath(agentSocketPath)
		if err != nil {
			return err
		}
		st, inspectErr := inspectAgentSocket(sockPath)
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
		if jsonOutput {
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

var agentStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "[Agent-Safe: Opaque] Check or stop the Locksmith SSH agent listener",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { agentSocketPath = "" }()
		sockPath, err := resolveAgentSocketPath(agentSocketPath)
		if err != nil {
			return err
		}
		st, inspectErr := inspectAgentSocket(sockPath)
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
			if jsonOutput {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"socket_path": sockPath,
					"stopped":     false,
					"reachable":   false,
					"detail":      "SSH agent is not running",
				})
			}
			if !globalQuiet {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Locksmith SSH agent is not running at %s\n", sockPath)
			}
			return nil
		}
		if st.Stale {
			if rErr := safeRemoveAgentSocket(sockPath); rErr != nil {
				return rErr
			}
			if jsonOutput {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"socket_path": sockPath,
					"stopped":     true,
					"reachable":   false,
					"detail":      "Removed stale dead SSH agent socket",
				})
			}
			if !globalQuiet {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed stale dead SSH agent socket at %s\n", sockPath)
			}
			return nil
		}
		if jsonOutput {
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
			Rendered:       jsonOutput,
		}
	},
}

var agentGCCmd = &cobra.Command{
	Use:   "gc",
	Short: "[Agent-Safe: Opaque] Safely remove a verified stale SSH agent Unix socket",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() { agentSocketPath = "" }()
		sockPath, err := resolveAgentSocketPath(agentSocketPath)
		if err != nil {
			return err
		}
		st, inspectErr := inspectAgentSocket(sockPath)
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
		if jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
				"socket_path": sockPath,
				"removed":     removed,
				"reason":      reason,
			})
		}
		if !globalQuiet {
			if removed {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed stale SSH agent socket: %s\n", sockPath)
			} else {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Skipped agent gc for %s: %s\n", sockPath, reason)
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(agentCmd)
	agentCmd.AddCommand(agentStartCmd)
	agentCmd.AddCommand(agentAddCmd)
	agentCmd.AddCommand(agentMigrateCmd)
	agentCmd.AddCommand(agentKeygenCmd)
	agentCmd.AddCommand(agentStatusCmd)
	agentCmd.AddCommand(agentHealthCmd)
	agentCmd.AddCommand(agentEnvCmd)
	agentCmd.AddCommand(agentStopCmd)
	agentCmd.AddCommand(agentGCCmd)

	agentCmd.PersistentFlags().StringVar(&agentSocketPath, "socket", "", "Override Unix socket path (default ~/.locksmith/ssh-agent.sock)")
	agentStartCmd.Flags().StringArrayVar(&agentAllowedCallers, "allow-caller", nil, "Additional absolute executable paths allowed to dial the SSH agent")
	agentStartCmd.Flags().BoolVar(&agentNoPeerAuth, "no-peer-auth", false, "Disable kernel peer caller allowlist verification (not recommended)")

	agentMigrateCmd.Flags().BoolVar(&agentMigrateShred, "shred", false, "Zero-overwrite and unlink plaintext private key after read-back vault verification")
	agentMigrateCmd.Flags().BoolVar(&agentMigrateKeepSrc, "keep-source", true, "Keep plaintext private key on disk instead of shredding (set --keep-source=false or --shred to wipe)")
	agentMigrateCmd.Flags().BoolVar(&agentPassphraseStdin, "passphrase-stdin", false, "Read private key decryption passphrase from stdin")

	agentKeygenCmd.Flags().BoolVar(&agentKeygenEnclave, "enclave", true, "Generate key inside hardware Secure Enclave (non-exportable P-256)")
	agentKeygenCmd.Flags().StringVar(&agentKeygenType, "type", "", "SSH key type (enclave|ed25519|mldsa44-ed25519); defaults to --enclave setting")
}
