package cmd

import (
	"bufio"
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/agent"
	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
)

var (
	agentSocketPath       string
	agentAllowedCallers   []string
	agentNoPeerAuth       bool
	agentMigrateShred     bool
	agentMigrateKeepSrc   bool
	agentPassphraseStdin  bool
	agentKeygenEnclave    bool
)

var agentCmd = &cobra.Command{
	Use:     "agent",
	GroupID: GroupPlugins,
	Short:   "[Agent-Safe] Manage the locksmith SSH and GPG agent",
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
		keyName := args[0]
		privPath := args[1]

		privBytes, err := os.ReadFile(filepath.Clean(privPath))
		if err != nil {
			return fmt.Errorf("failed to read private key file: %w", err)
		}
		defer slice.ExplicitBzero(privBytes)

		// Parse and validate the private key
		privKey, err := ssh.ParseRawPrivateKey(privBytes)
		if err != nil {
			return fmt.Errorf("failed to parse private key (for passphrased keys use 'locksmith agent migrate'): %w", err)
		}

		signer, ok := privKey.(crypto.Signer)
		if !ok {
			return fmt.Errorf("private key does not support public key derivation")
		}

		// Derive public key
		pubKey, err := ssh.NewPublicKey(signer.Public())
		if err != nil {
			return fmt.Errorf("failed to derive public key: %w", err)
		}
		pubKeyStr := string(ssh.MarshalAuthorizedKey(pubKey))

		// Store private key in locksmith vault (with 10-year expiry)
		secretName := "ssh/" + keyName
		forever := time.Now().Add(365 * 24 * time.Hour * 10)
		if err := ls.SetWithBiometrics(secretName, privBytes, forever, globalBiometricReqs); err != nil {
			return fmt.Errorf("failed to store private key: %w", err)
		}

		// Update agent public keys file
		records, err := agent.LoadSSHKeyRecords()
		if err != nil {
			return fmt.Errorf("failed to load public key records: %w", err)
		}

		exists := false
		for i, record := range records {
			if record.Name == keyName {
				records[i].PublicKey = pubKeyStr
				exists = true
				break
			}
		}
		if !exists {
			records = append(records, agent.SSHKeyRecord{
				Name:      keyName,
				PublicKey: pubKeyStr,
			})
		}

		if err := agent.SaveSSHKeyRecords(records); err != nil {
			return fmt.Errorf("failed to save public key records: %w", err)
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Successfully added key '%s' to Locksmith agent.\n", keyName)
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

var agentKeygenCmd = &cobra.Command{
	Use:          "keygen <keyname>",
	Short:        "Generate a hardware Secure Enclave P-256 (default) or biometric vault Ed25519 SSH key",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		keyName := args[0]
		if !agentKeygenEnclave {
			rec, err := agent.GenerateVaultKey(ls, keyName)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Generated biometric vault Ed25519 SSH key '%s' (zero plaintext written to disk).\n%s", rec.Name, rec.PublicKey)
			return nil
		}
		rec, err := agent.GenerateEnclaveKey(keyName, globalBiometricReqs, nil)
		if err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Generated non-exportable Secure Enclave P-256 SSH key '%s'.\n%s", rec.Name, rec.PublicKey)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(agentCmd)
	agentCmd.AddCommand(agentStartCmd)
	agentCmd.AddCommand(agentAddCmd)
	agentCmd.AddCommand(agentMigrateCmd)
	agentCmd.AddCommand(agentKeygenCmd)

	agentStartCmd.Flags().StringVar(&agentSocketPath, "socket", "", "Override Unix socket path (default ~/.locksmith/ssh-agent.sock)")
	agentStartCmd.Flags().StringArrayVar(&agentAllowedCallers, "allow-caller", nil, "Additional absolute executable paths allowed to dial the SSH agent")
	agentStartCmd.Flags().BoolVar(&agentNoPeerAuth, "no-peer-auth", false, "Disable kernel peer caller allowlist verification (not recommended)")

	agentMigrateCmd.Flags().BoolVar(&agentMigrateShred, "shred", false, "Zero-overwrite and unlink plaintext private key after read-back vault verification")
	agentMigrateCmd.Flags().BoolVar(&agentMigrateKeepSrc, "keep-source", true, "Keep plaintext private key on disk instead of shredding (set --keep-source=false or --shred to wipe)")
	agentMigrateCmd.Flags().BoolVar(&agentPassphraseStdin, "passphrase-stdin", false, "Read private key decryption passphrase from stdin")

	agentKeygenCmd.Flags().BoolVar(&agentKeygenEnclave, "enclave", true, "Generate key inside hardware Secure Enclave (non-exportable P-256)")
}
