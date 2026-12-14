package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(newPolicyCmd())
}

func newPolicyCmd() *cobra.Command {
	policyCmd := &cobra.Command{
		Use:           "policy",
		Short:         "[Agent-Safe: Opaque] PPMS v1 policy manifest and EPVP v1 delegated validation (zero Touch ID)",
		GroupID:       GroupDiagnostics,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	manifestCmd := &cobra.Command{
		Use:           "manifest",
		Short:         "Emit Locksmith's canonical PPMS v1 policy manifest JSON",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			raw := epvp.ManifestBytes()
			if _, err := cmd.OutOrStdout().Write(raw); err != nil {
				return err
			}
			if len(raw) > 0 && raw[len(raw)-1] != '\n' {
				_, _ = fmt.Fprintln(cmd.OutOrStdout())
			}
			return nil
		},
	}

	var useStdin bool
	validateCmd := &cobra.Command{
		Use:           "validate",
		Short:         "Validate an EPVP v1 JSON policy block read strictly from stdin (zero biometrics)",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !useStdin || len(args) > 0 {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_POLICY_USAGE",
					Summary:        "locksmith policy validate requires --stdin with no positional arguments",
					RemediationCmd: "echo '{\"protocol_version\":\"1.0\",\"tool\":\"locksmith\",\"policy\":{...}}' | locksmith policy validate --stdin",
					WhyOneLiner:    "Policy blocks must stream via stdin rather than argv to avoid leaking payloads in process listings.",
					ExitCode:       2,
				}
			}
			resp := epvp.ValidateReader(cmd.InOrStdin())
			if err := json.NewEncoder(cmd.OutOrStdout()).Encode(resp); err != nil {
				return err
			}
			if !resp.Valid {
				return &ux.FixForwardError{
					Tool:        "locksmith",
					Code:        "LOCKSMITH_POLICY_INVALID",
					Summary:     fmt.Sprintf("EPVP policy validation failed with %d error(s)", len(resp.Errors)),
					WhyOneLiner: "Inspect the structured JSON validation errors emitted on stdout.",
					ExitCode:    1,
				}
			}
			return nil
		},
	}
	validateCmd.Flags().BoolVar(&useStdin, "stdin", false, "Read EPVP v1 JSON envelope from stdin (required)")

	policyCmd.AddCommand(manifestCmd)
	policyCmd.AddCommand(validateCmd)
	return policyCmd
}
