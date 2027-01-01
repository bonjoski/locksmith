package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/agent"
	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

type agentOptions struct {
	socketPath string
	logFormat  string
	logLevel   string
}

var errNetClosed = errors.New("use of closed network connection")

func newAgentCmd(app *App) *cobra.Command {
	opts := &agentOptions{}
	cmd := &cobra.Command{
		Use:     "agent",
		GroupID: GroupPlugins,
		Short:   "[Agent-Safe: Opaque] Manage the locksmith SSH/GPG agent (start|add|migrate|keygen|status|health|env|stop|gc)",
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if err := configureStderrLogger(opts.logFormat, opts.logLevel, cmd.ErrOrStderr()); err != nil {
				return err
			}
			return app.persistentPreRunE(cmd, args)
		},
	}
	cmd.PersistentFlags().StringVar(&opts.socketPath, "socket", "", "Override Unix socket path (default ~/.locksmith/ssh-agent.sock)")
	cmd.PersistentFlags().StringVar(&opts.logFormat, "log-format", "json", "Structured log format on stderr (json or text)")
	cmd.PersistentFlags().StringVar(&opts.logLevel, "log-level", "info", "Minimum log level (debug, info, warn, or error)")

	cmd.AddCommand(
		newAgentStartCmd(app, opts),
		newAgentAddCmd(app),
		newAgentMigrateCmd(app),
		newAgentKeygenCmd(app),
		newAgentStatusCmd(app, opts),
		newAgentHealthCmd(app, opts),
		newAgentEnvCmd(app, opts),
		newAgentStopCmd(app, opts),
		newAgentGCCmd(app, opts),
	)
	return cmd
}

func newAgentStartCmd(app *App, opts *agentOptions) *cobra.Command {
	var allowedCallers []string
	var noPeerAuth bool
	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the hardened locksmith SSH agent with peer-caller attestation",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := agent.DefaultAgentConfig()
			if err != nil {
				return err
			}
			if strings.TrimSpace(opts.socketPath) != "" {
				cfg.SocketPath = filepath.Clean(opts.socketPath)
			}
			if len(allowedCallers) > 0 {
				cfg.AllowedCallers = append(cfg.AllowedCallers, allowedCallers...)
			}
			cfg.RequirePeerAuth = !noPeerAuth

			listener, err := agent.ListenSecureUnixSocket(cfg.SocketPath)
			if err != nil {
				return err
			}
			defer func() {
				if closeErr := listener.Close(); closeErr != nil && !errors.Is(closeErr, errNetClosed) {
					slog.Warn("error closing agent listener", "error", closeErr)
				}
				_ = os.Remove(cfg.SocketPath)
			}()

			fmt.Fprintf(cmd.OutOrStdout(), "Locksmith SSH Agent listening on UNIX socket (0600, peer_auth=%v): %s\n", cfg.RequirePeerAuth, cfg.SocketPath)
			fmt.Fprintf(cmd.OutOrStdout(), "To use this agent, run:\n  export SSH_AUTH_SOCK=%s\n", cfg.SocketPath)

			sshAgent := agent.NewLocksmithAgentWithConfig(app.Locksmith, cfg)
			return sshAgent.Serve(listener)
		},
	}
	cmd.Flags().StringArrayVar(&allowedCallers, "allow-caller", nil, "Additional absolute executable paths allowed to dial the SSH agent")
	cmd.Flags().BoolVar(&noPeerAuth, "no-peer-auth", false, "Disable kernel peer caller allowlist verification (not recommended)")
	return cmd
}

func newAgentAddCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "add <keyname> <path-to-private-key>",
		Short: "Add a private key to the Locksmith vault and register it with the agent",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			rec, err := agent.MigrateKey(app.Locksmith, args[1], args[0], nil, false)
			if err != nil {
				return fmt.Errorf("failed to add key (for passphrased keys use 'locksmith agent migrate'): %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Successfully added key '%s' to Locksmith agent.\n", rec.Name)
			return nil
		},
	}
}

func newAgentMigrateCmd(app *App) *cobra.Command {
	var shred bool
	var keepSrc bool
	var passphraseStdin bool
	cmd := &cobra.Command{
		Use:   "migrate <keyname> <path-to-private-key>",
		Short: "Import an OpenSSH private key into Locksmith and optionally shred the disk copy",
		Long: `Import an existing OpenSSH private key (including passphrase-protected keys) into Locksmith vault custody.

Shredding contract (harmonized with 'locksmith migrate'):
  • Default: retains the source private key on disk (--keep-source=true, --shred=false) to prevent accidental SSH lockout.
  • Pass --shred (or --keep-source=false) to zero-overwrite, sync, and unlink the plaintext private key AFTER read-back vault verification (preserving any .pub file).`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			keyName := args[0]
			privPath := args[1]

			shredChanged := cmd.Flags().Changed("shred")
			keepChanged := cmd.Flags().Changed("keep-source")
			if shredChanged && keepChanged && shred && keepSrc {
				return errors.New("conflicting flags: --shred and --keep-source cannot both be true")
			}
			effectiveShred := shred
			if keepChanged && !keepSrc {
				effectiveShred = true
			}
			if keepChanged && keepSrc {
				effectiveShred = false
			}

			var passphrase []byte
			if passphraseStdin {
				reader := bufio.NewReader(cmd.InOrStdin())
				line, err := reader.ReadBytes('\n')
				if err != nil && !errors.Is(err, io.EOF) {
					return fmt.Errorf("failed to read passphrase from stdin: %w", err)
				}
				passphrase = []byte(strings.TrimRight(string(line), "\r\n"))
				slice.ExplicitBzero(line)
				defer slice.ExplicitBzero(passphrase)
			}

			rec, err := agent.MigrateKey(app.Locksmith, privPath, keyName, passphrase, effectiveShred)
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
	cmd.Flags().BoolVar(&shred, "shred", false, "Zero-overwrite and unlink plaintext private key after read-back vault verification")
	cmd.Flags().BoolVar(&keepSrc, "keep-source", true, "Keep plaintext private key on disk instead of shredding (set --keep-source=false or --shred to wipe)")
	cmd.Flags().BoolVar(&passphraseStdin, "passphrase-stdin", false, "Read private key decryption passphrase from stdin")
	return cmd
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

func newAgentKeygenCmd(app *App) *cobra.Command {
	var enclave bool
	var keyType string
	cmd := &cobra.Command{
		Use:          "keygen <keyname>",
		Short:        "Generate a Secure Enclave P-256 (default), vault Ed25519, or opt-in ssh-mldsa44-ed25519 SSH key",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			keyName := args[0]
			mode, err := resolveAgentKeygenMode(cmd.Flags().Changed("enclave"), enclave, cmd.Flags().Changed("type"), keyType)
			if err != nil {
				return err
			}
			switch mode {
			case agent.KeyTypeEd25519:
				rec, err := agent.GenerateVaultKey(app.Locksmith, keyName)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Generated biometric vault Ed25519 SSH key '%s' (zero plaintext written to disk).\n%s", rec.Name, rec.PublicKey)
				return nil
			case agent.KeyTypeMLDSA44Ed25519:
				rec, err := agent.GenerateVaultCompositeKey(app.Locksmith, keyName)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Generated biometric vault composite %s SSH key '%s' (zero plaintext written to disk).\n%s", ssh.KeyAlgoMLDSA44Ed25519, rec.Name, rec.PublicKey)
				return nil
			default:
				rec, err := agent.GenerateEnclaveKey(keyName, app.BiometricReqs, nil)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Generated non-exportable Secure Enclave P-256 SSH key '%s'.\n%s", rec.Name, rec.PublicKey)
				return nil
			}
		},
	}
	cmd.Flags().BoolVar(&enclave, "enclave", true, "Generate key inside hardware Secure Enclave (non-exportable P-256)")
	cmd.Flags().StringVar(&keyType, "type", "", "SSH key type (enclave|ed25519|mldsa44-ed25519); defaults to --enclave setting")
	return cmd
}
