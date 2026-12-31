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

type stepUpOptions struct {
	challenge string
	severity  string
	ttl       time.Duration
	audience  string
	raw       bool
	verify    string
	pubKey    string
	status    bool
	revoke    bool
	socket    string
}

func newStepUpCmd(app *App) *cobra.Command {
	opts := &stepUpOptions{}
	cmd := &cobra.Command{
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
			return runStepUpCmd(app, opts, cmd)
		},
	}
	cmd.Flags().StringVar(&opts.challenge, "challenge", "", "Challenge description requiring authorization (e.g. \"Approve raw disk write\")")
	cmd.Flags().StringVar(&opts.severity, "severity", "CRITICAL", "Severity level (CRITICAL, HIGH, MEDIUM, LOW)")
	cmd.Flags().DurationVar(&opts.ttl, "ttl", 5*time.Minute, "Attestation token validity duration (e.g. 5m, 60s)")
	cmd.Flags().StringVar(&opts.audience, "audience", "aegisbox", "Target audience for the attestation token")
	cmd.Flags().BoolVar(&opts.raw, "raw", false, "Output only the raw signed token string for scripting")
	cmd.Flags().StringVar(&opts.verify, "verify", "", "Verify an existing attestation token")
	cmd.Flags().StringVar(&opts.pubKey, "pubkey", "", "Base64URL public key for verification (defaults to local attestation key)")
	cmd.Flags().BoolVar(&opts.status, "status", false, "Inspect active biometric lease TTL and daemon socket liveness (read-only, zero Touch ID)")
	cmd.Flags().BoolVar(&opts.revoke, "revoke", false, "Revoke all active ephemeral leases and sessions on the local daemon")
	cmd.Flags().StringVar(&opts.socket, "socket", "", "Override daemon Unix socket path for --status / --revoke")
	return cmd
}

func runStepUpStatus(app *App, opts *stepUpOptions, cmd *cobra.Command) error {
	status := locksmith.ProbeLeaseStatus(opts.socket)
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
	_, _ = fmt.Fprintf(out, "Daemon Reachable: %v (%s)\n", status.DaemonReachable, status.SocketPath)
	_, _ = fmt.Fprintf(out, "Active Lease:     %v\n", status.ActiveLease)
	_, _ = fmt.Fprintf(out, "Remaining TTL:    %ds\n", status.RemainingSec)
	_, _ = fmt.Fprintf(out, "Burst Remaining:  %d\n", status.BurstRemaining)
	return nil
}

func runStepUpRevoke(app *App, opts *stepUpOptions, cmd *cobra.Command) error {
	revoked, reachable, err := locksmith.RevokeAllLeases(opts.socket)
	if err != nil {
		return err
	}
	status := locksmith.ProbeLeaseStatus(opts.socket)
	if app.JSONOutput {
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
	if !app.Quiet {
		if !reachable {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "No reachable daemon at %s (0 leases revoked).\n", status.SocketPath)
		} else {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Revoked %d active lease(s)/session(s) on %s.\n", revoked, status.SocketPath)
		}
	}
	return nil
}

func runStepUpVerify(opts *stepUpOptions, cmd *cobra.Command) error {
	var pubKey *mldsa.PublicKey
	if opts.pubKey != "" {
		pubBytes, err := base64.RawURLEncoding.DecodeString(opts.pubKey)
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
	verified, err := stepup.Verify(opts.verify, pubKey)
	if err != nil {
		return fmt.Errorf("attestation verification failed: %w", err)
	}
	if opts.raw {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "VALID")
		return nil
	}
	out, err := json.MarshalIndent(verified, "", "  ")
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(out))
	return nil
}

func runStepUpCmd(app *App, opts *stepUpOptions, cmd *cobra.Command) error {
	if opts.status {
		return runStepUpStatus(app, opts, cmd)
	}
	if opts.revoke {
		return runStepUpRevoke(app, opts, cmd)
	}
	if opts.verify != "" {
		return runStepUpVerify(opts, cmd)
	}
	if strings.TrimSpace(opts.challenge) == "" {
		return errors.New("--challenge is required (e.g. --challenge=\"Approve raw disk write\"), or use --status / --revoke")
	}
	req := stepup.StepUpRequest{
		Challenge: opts.challenge,
		Severity:  stepup.NormalizeSeverity(opts.severity),
		TTL:       opts.ttl,
		Audience:  opts.audience,
	}
	var authOpts []stepup.Option
	if app.StepUpAuthenticator != nil {
		authOpts = append(authOpts, stepup.WithAuthenticator(app.StepUpAuthenticator))
	}
	token, err := stepup.Authorize(cmd.Context(), req, authOpts...)
	if err != nil {
		return err
	}
	if opts.raw {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), token.RawToken)
		return nil
	}
	out, err := json.MarshalIndent(token, "", "  ")
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), string(out))
	return nil
}
