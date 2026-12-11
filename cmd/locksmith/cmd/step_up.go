package cmd

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/stepup"
	"github.com/spf13/cobra"
)

var (
	stepUpChallenge string
	stepUpSeverity  string
	stepUpTTL       time.Duration
	stepUpAudience  string
	stepUpRaw       bool
	stepUpVerify    string
	stepUpPubKey    string
	stepUpStatus    bool
	stepUpRevoke    bool
	stepUpSocket    string

	// Mockable for tests
	stepUpAuthenticator stepup.BiometricAuthenticator
)

var stepUpCmd = &cobra.Command{
	Use:     "step-up",
	Aliases: []string{"stepup"},
	GroupID: GroupIdentity,
	Short:   "[Human-Interactive] Trigger biometric challenge or inspect/revoke lease TTL (--status/--revoke)",
	Long: `Triggers a platform native biometric challenge (Touch ID on macOS via LocalAuthentication,
Windows Hello on Windows via UserConsentVerifier) for step-up authorization,
and outputs a signed cryptographic attestation token on success.

Non-interactive read-only / lifecycle modes (zero Touch ID prompts, zero secret bytes):
  locksmith step-up --status [--json]   Inspect active 300s lease remaining TTL and burst budget
  locksmith step-up --revoke [--json]   Immediately revoke all active leases on the local daemon`,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() {
			stepUpStatus = false
			stepUpRevoke = false
			stepUpSocket = ""
		}()

		// Read-only lease TTL status mode (zero Touch ID, zero secret material)
		if stepUpStatus {
			status := locksmith.ProbeLeaseStatus(stepUpSocket)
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
			fmt.Fprintf(out, "Daemon Reachable: %v (%s)\n", status.DaemonReachable, status.SocketPath)
			fmt.Fprintf(out, "Active Lease:     %v\n", status.ActiveLease)
			fmt.Fprintf(out, "Remaining TTL:    %ds\n", status.RemainingSec)
			fmt.Fprintf(out, "Burst Remaining:  %d\n", status.BurstRemaining)
			return nil
		}

		// Revoke active daemon leases (zero Touch ID, zero secret material)
		if stepUpRevoke {
			revoked, reachable, err := locksmith.RevokeAllLeases(stepUpSocket)
			if err != nil {
				return err
			}
			status := locksmith.ProbeLeaseStatus(stepUpSocket)
			if jsonOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(map[string]any{
					"daemon_reachable":  reachable,
					"socket_path":       status.SocketPath,
					"revoked_count":     revoked,
					"active_lease":      status.ActiveLease,
					"remaining_seconds": status.RemainingSec,
					"burst_remaining":   status.BurstRemaining,
				})
			}
			if !globalQuiet {
				if !reachable {
					fmt.Fprintf(cmd.OutOrStdout(), "No reachable daemon at %s (0 leases revoked).\n", status.SocketPath)
				} else {
					fmt.Fprintf(cmd.OutOrStdout(), "Revoked %d active lease(s)/session(s) on %s.\n", revoked, status.SocketPath)
				}
			}
			return nil
		}

		// Verification mode
		if stepUpVerify != "" {
			var pubKey *mldsa.PublicKey
			if stepUpPubKey != "" {
				pubBytes, err := base64.RawURLEncoding.DecodeString(stepUpPubKey)
				if err != nil {
					return fmt.Errorf("invalid base64url public key: %w", err)
				}
				pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubBytes)
				if err != nil {
					return fmt.Errorf("invalid ML-DSA-87 public key: %w", err)
				}
				pubKey = pk
			} else {
				var err error
				pubKey, err = stepup.GetAttestationPublicKey()
				if err != nil {
					return fmt.Errorf("failed to obtain local attestation public key: %w", err)
				}
			}

			verified, err := stepup.Verify(stepUpVerify, pubKey)
			if err != nil {
				return fmt.Errorf("attestation verification failed: %w", err)
			}

			if stepUpRaw {
				fmt.Fprintln(cmd.OutOrStdout(), "VALID")
				return nil
			}

			out, err := json.MarshalIndent(verified, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), string(out))
			return nil
		}

		// Step-up Challenge mode
		if strings.TrimSpace(stepUpChallenge) == "" {
			return errors.New("--challenge is required (e.g. --challenge=\"Approve raw disk write\"), or use --status / --revoke")
		}

		req := stepup.StepUpRequest{
			Challenge: stepUpChallenge,
			Severity:  stepup.NormalizeSeverity(stepUpSeverity),
			TTL:       stepUpTTL,
			Audience:  stepUpAudience,
		}

		var opts []stepup.Option
		if stepUpAuthenticator != nil {
			opts = append(opts, stepup.WithAuthenticator(stepUpAuthenticator))
		}

		token, err := stepup.Authorize(cmd.Context(), req, opts...)
		if err != nil {
			return err
		}

		if stepUpRaw {
			fmt.Fprintln(cmd.OutOrStdout(), token.RawToken)
			return nil
		}

		out, err := json.MarshalIndent(token, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	},
}

func init() {
	stepUpCmd.Flags().StringVar(&stepUpChallenge, "challenge", "", "Challenge description requiring authorization (e.g. \"Approve raw disk write\")")
	stepUpCmd.Flags().StringVar(&stepUpSeverity, "severity", "CRITICAL", "Severity level (CRITICAL, HIGH, MEDIUM, LOW)")
	stepUpCmd.Flags().DurationVar(&stepUpTTL, "ttl", 5*time.Minute, "Attestation token validity duration (e.g. 5m, 60s)")
	stepUpCmd.Flags().StringVar(&stepUpAudience, "audience", "aegisbox", "Target audience for the attestation token")
	stepUpCmd.Flags().BoolVar(&stepUpRaw, "raw", false, "Output only the raw signed token string for scripting")
	stepUpCmd.Flags().StringVar(&stepUpVerify, "verify", "", "Verify an existing attestation token")
	stepUpCmd.Flags().StringVar(&stepUpPubKey, "pubkey", "", "Base64URL public key for verification (defaults to local attestation key)")
	stepUpCmd.Flags().BoolVar(&stepUpStatus, "status", false, "Inspect active biometric lease TTL and daemon socket liveness (read-only, zero Touch ID)")
	stepUpCmd.Flags().BoolVar(&stepUpRevoke, "revoke", false, "Revoke all active ephemeral leases and sessions on the local daemon")
	stepUpCmd.Flags().StringVar(&stepUpSocket, "socket", "", "Override daemon Unix socket path for --status / --revoke")

	rootCmd.AddCommand(stepUpCmd)
}
