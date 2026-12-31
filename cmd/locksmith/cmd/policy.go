package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

func isPolicyExemptCommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	cmd := args[0]
	var sub string
	if len(args) > 1 {
		sub = args[1]
	}
	switch cmd {
	case "help", "-h", "-help", "--help", "version", "-v", "-version", "--version", "doctor":
		return true
	case "policy":
		return sub == "manifest" || sub == "validate" || sub == "help" || sub == "-h" || sub == "-help" || sub == "--help"
	}
	if len(args) == 2 && (sub == "-h" || sub == "-help" || sub == "--help") {
		switch cmd {
		case "get", "add", "delete", "rm", "list", "ls", "exists", "rotate", "run", "slice", "exec", "env",
			"mcp", "ca", "daemon", "agent", "step-up", "migrate", "credential", "docker-cred", "docker-build",
			"aws-creds", "kube-token", "git-sign", "sign-assertion", "cockpit", "integrations", "token", "completion":
			return true
		}
	}
	return false
}

func isPolicyExemptCobraCmd(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	parent := cmd.Parent()
	if parent != nil && parent.Parent() == nil && parent.Name() == "locksmith" {
		switch cmd.Name() {
		case "doctor", "version", "help", "policy":
			return true
		}
	}
	if parent != nil && parent.Name() == "policy" && parent.Parent() != nil && parent.Parent().Parent() == nil && parent.Parent().Name() == "locksmith" {
		switch cmd.Name() {
		case "manifest", "validate", "help":
			return true
		}
	}
	return false
}

func newInvalidPolicyFixForward(pErr error) *ux.FixForwardError {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	return &ux.FixForwardError{
		Tool:           "locksmith",
		Code:           "LOCKSMITH_POLICY_INVALID",
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "locksmith policy validate --stdin",
		WhyOneLiner:    "BONJOSKI_POLICY_LOCKSMITH failed fail-closed PPMS v1 schema validation at startup.",
		ExitCode:       ux.ExitPolicyDeny,
	}
}

func newPolicyBlockFixForward(code string, pErr error, why string) *ux.FixForwardError {
	field := "$"
	var pe *epvp.PolicyError
	if errors.As(pErr, &pe) && pe.Field != "" {
		field = pe.Field
	}
	return &ux.FixForwardError{
		Tool:           "locksmith",
		Code:           code,
		EnvVar:         epvp.PolicyEnvVar,
		Field:          field,
		Summary:        ux.SanitizeSingleLine(pErr.Error()),
		RemediationCmd: "locksmith policy validate --stdin",
		WhyOneLiner:    why,
		ExitCode:       ux.ExitPolicyDeny,
	}
}

func startupPolicyPreflight(args []string) error {
	if isPolicyExemptCommand(args) {
		return nil
	}
	if _, _, pErr := epvp.LoadFromEnv(); pErr != nil {
		return newInvalidPolicyFixForward(pErr)
	}
	return nil
}

func firstNonEmptyArg(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	return ""
}

func resolveSliceCandidate(cmd *cobra.Command, args []string) string {
	dashIdx := cmd.ArgsLenAtDash()
	if dashIdx > 0 || (dashIdx == -1 && len(args) > 1) {
		return firstNonEmptyArg(args)
	}
	return ""
}

func resolveRunCandidate(cmd *cobra.Command, args []string) string {
	sliceVal, _ := cmd.Flags().GetString("slice")
	if strings.TrimSpace(sliceVal) != "" && sliceVal != "true" {
		return sliceVal
	}
	if sliceVal == "true" && cmd.ArgsLenAtDash() > 0 {
		return firstNonEmptyArg(args)
	}
	return ""
}

func resolveSecretPolicyCandidate(cmd *cobra.Command, args []string) string {
	switch cmd.Name() {
	case "get", "delete", "rm", "exists", "rotate":
		return firstNonEmptyArg(args)
	case "add":
		addGit, _ := cmd.Flags().GetBool("git")
		if !addGit {
			return firstNonEmptyArg(args)
		}
	case "slice":
		return resolveSliceCandidate(cmd, args)
	case "run":
		return resolveRunCandidate(cmd, args)
	}
	return ""
}

func enforceSecretPolicyForCommand(cmd *cobra.Command, args []string, pol epvp.Policy) error {
	if cmd == nil {
		return nil
	}
	candidate := resolveSecretPolicyCandidate(cmd, args)
	if candidate == "" {
		return nil
	}
	if err := pol.CheckSecretNameAllowed(candidate); err != nil {
		return newPolicyBlockFixForward("LOCKSMITH_POLICY_SECRET_BLOCKED", err, "Secret name prefix is blocked by BONJOSKI_POLICY_LOCKSMITH disallowed_secret_prefixes.")
	}
	return nil
}

func makeSecretPolicyChecker(pol epvp.Policy) func(key string) error {
	return func(key string) error {
		if err := pol.CheckSecretNameAllowed(key); err != nil {
			return newPolicyBlockFixForward("LOCKSMITH_POLICY_SECRET_BLOCKED", err, "Secret name prefix is blocked by BONJOSKI_POLICY_LOCKSMITH disallowed_secret_prefixes.")
		}
		return nil
	}
}

func checkCACommandPolicy(effectiveTTL time.Duration, spiffeID string) error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return newInvalidPolicyFixForward(envErr)
	}
	if !epvpActive {
		return nil
	}
	if err := epvpPol.CheckCertTTL(effectiveTTL); err != nil {
		return newPolicyBlockFixForward("LOCKSMITH_POLICY_CERT_DENIED", err, "Certificate issuance is restricted by BONJOSKI_POLICY_LOCKSMITH policy.")
	}
	if spiffeID != "" {
		if err := epvpPol.CheckSPIFFEIDAllowed(spiffeID); err != nil {
			return newPolicyBlockFixForward("LOCKSMITH_POLICY_SPIFFE_DENIED", err, "SPIFFE ID is restricted by BONJOSKI_POLICY_LOCKSMITH allowed_spiffe_id_patterns.")
		}
	}
	return nil
}

func newPolicyCmd(_ *App) *cobra.Command {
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
