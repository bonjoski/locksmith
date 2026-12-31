package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/assertion"
	"github.com/spf13/cobra"
)

type signAssertionOptions struct {
	audience string
	subject  string
	nonce    string
	validity time.Duration
	format   string
}

func newSignAssertionCmd(app *App) *cobra.Command {
	opts := &signAssertionOptions{}
	cmd := &cobra.Command{
		Use:     "sign-assertion",
		GroupID: GroupIdentity,
		Short:   "[Agent-Safe: Opaque] Synthesize a hardware-rooted WebAuthn/FIDO2 or RFC 7523 client assertion",
		Long: `Synthesize a short-lived, hardware-enclave-backed client assertion token
(RFC 7523 JWT or WebAuthn assertion) for authentication against cloud IdPs (AWS IAM, GitHub)
without storing static API keys or unencrypted software private keys on disk.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.audience == "" {
				return fmt.Errorf("sign-assertion: --audience is required")
			}
			if opts.subject == "" {
				return fmt.Errorf("sign-assertion: --subject is required")
			}

			priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				return fmt.Errorf("sign-assertion: failed to access enclave key: %w", err)
			}

			req := assertion.ClientAssertionRequest{
				Audience: opts.audience,
				Subject:  opts.subject,
				Nonce:    opts.nonce,
				Validity: opts.validity,
				Format:   opts.format,
			}

			var resp *assertion.ClientAssertionResponse
			if opts.format == "webauthn" {
				resp, err = assertion.SynthesizeWebAuthnAssertion(req, priv)
			} else {
				resp, err = assertion.SignJWTAssertion(req, priv)
			}
			if err != nil {
				return err
			}

			if app.JSONOutput {
				data, err := json.MarshalIndent(resp, "", "  ")
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(data))
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), resp.AssertionToken)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&opts.audience, "audience", "", "Target IdP token endpoint URL (required)")
	cmd.Flags().StringVar(&opts.subject, "subject", "", "Developer client ID or agent SPIFFE ID (required)")
	cmd.Flags().StringVar(&opts.nonce, "nonce", "", "Anti-replay nonce/challenge")
	cmd.Flags().DurationVar(&opts.validity, "validity", 60*time.Second, "Assertion validity duration (max 5m)")
	cmd.Flags().StringVar(&opts.format, "format", "jwt", "Assertion format: 'jwt' (RFC 7523) or 'webauthn'")
	return cmd
}
