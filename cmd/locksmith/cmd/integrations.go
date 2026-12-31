package cmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/internal/aiprovider"
	"github.com/bonjoski/locksmith/v2/internal/redact"
	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/spf13/cobra"
)

const integrationMigrateSecretTTL = 30 * 24 * time.Hour

func newIntegrationsCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "integrations",
		GroupID: GroupDiagnostics,
		Short:   "[Human-Interactive] Hardening tools for CLI integrations",
	}
	cmd.AddCommand(
		newIntegrationsDoctorCmd(app),
		newIntegrationsScrubCmd(app),
		newIntegrationsAliasesCmd(app),
		newIntegrationsMigrateCmd(app),
	)
	return cmd
}

func newIntegrationsAliasesCmd(_ *App) *cobra.Command {
	var aliasShell string
	cmd := &cobra.Command{
		Use:   "aliases [integration|all]",
		Short: "Show alias suggestions and missing alias support by integration",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "all"
			if len(args) == 1 {
				target = args[0]
			}

			targets := integrationDoctorTargets(target)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Integration alias support:")
			shellName := normalizedAliasShell(aliasShell)
			for _, name := range targets {
				if aliasCmd, ok := integrationExecAliasCommand(name, shellName); ok {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s: built-in (suggestion: %s)\n", name, aliasCmd)
					continue
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s: no built-in alias yet\n", name)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&aliasShell, "shell", "auto", "Shell format for alias suggestions: auto|bash|zsh|fish|powershell|cmd")
	return cmd
}

func newIntegrationsDoctorCmd(app *App) *cobra.Command {
	var doctorPaths []string
	var doctorAI bool
	cmd := &cobra.Command{
		Use:   "doctor [integration|all]",
		Short: "Scan integration config files for plaintext token fields",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "all"
			if len(args) == 1 {
				target = args[0]
			}

			summary, findings, err := integrationDoctorReport(app.Locksmith, target, doctorPaths)
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Integration hardening report:")
			for _, line := range summary {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s\n", line)
			}

			if len(findings) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No plaintext integration tokens detected.")
				for _, note := range integrationDoctorNotes(target) {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s\n", note)
				}
				if doctorAI {
					if err := runRedactedDoctorAdvisory(cmd, summary, findings); err != nil {
						return err
					}
				}
				return nil
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Detected %d plaintext token field(s):\n", len(findings))
			for _, finding := range findings {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- PLAINTEXT [%s] %s (%s)\n", finding.Integration, finding.FilePath, finding.KeyPath)
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Run 'locksmith integrations scrub <integration|all>' to remove these fields.")

			if doctorAI {
				if err := runRedactedDoctorAdvisory(cmd, summary, findings); err != nil {
					return err
				}
			}
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&doctorPaths, "path", nil, "Additional file or directory path to scan (repeatable)")
	cmd.Flags().BoolVar(&doctorAI, "ai", false, "Use local sovereign AI inference to analyze findings and suggest remediation")
	return cmd
}

func runRedactedDoctorAdvisory(cmd *cobra.Command, summary []string, findings []locksmith.IntegrationPlaintextFinding) error {
	redactEngine := redact.NewEngine(redact.DefaultConfig())
	var rawPrompt strings.Builder
	rawPrompt.WriteString("Audit report summary:\n")
	for _, s := range summary {
		rawPrompt.WriteString(s + "\n")
	}
	if len(findings) == 0 {
		rawPrompt.WriteString("Status: Clean. No plaintext credentials found.\n")
	} else {
		fmt.Fprintf(&rawPrompt, "Status: Detected %d plaintext token finding(s).\n", len(findings))
		for _, f := range findings {
			fmt.Fprintf(&rawPrompt, "Finding: integration=%s, path=%s, key=%s\n", f.Integration, f.FilePath, f.KeyPath)
			if content, err := os.ReadFile(f.FilePath); err == nil {
				rawPrompt.WriteString("Snippet:\n")
				rawPrompt.Write(content)
				rawPrompt.WriteString("\n")
			}
		}
	}
	rawPrompt.WriteString("\nProvide security remediation recommendations.")

	redacted, tm, err := redactEngine.Redact(rawPrompt.String())
	if tm != nil {
		defer tm.Zeroize()
	}
	if err != nil {
		return fmt.Errorf("redaction failed: %w", err)
	}
	if err := redactEngine.FailClosedWireGuard([]byte(redacted)); err != nil {
		return fmt.Errorf("fail-closed wire guard blocked payload: %w", err)
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	prov := aiprovider.NewFromEnv()
	resp, err := prov.Complete(ctx, aiprovider.Request{
		Model: "auto",
		Messages: []aiprovider.Message{
			{Role: aiprovider.RoleUser, Content: redacted},
		},
	})
	if err != nil {
		return fmt.Errorf("ai completion failed: %w", err)
	}

	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\n[Local Redacted AI Advisory]")
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), resp.Content)
	return nil
}

func newIntegrationsMigrateCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "migrate [integration|all]",
		Short: "Import known plaintext integration secrets into Locksmith, then scrub them",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "all"
			if len(args) == 1 {
				target = args[0]
			}

			targets, err := integrationMigrateTargets(target)
			if err != nil {
				return err
			}

			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Integration migration report:")
			for _, name := range targets {
				stored, missing, migErr := migrateIntegrationSecrets(app.Locksmith, name)
				if migErr != nil {
					return migErr
				}

				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s: stored %d secret(s)\n", name, len(stored))
				for _, k := range stored {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  * %s\n", k)
				}
				for _, m := range missing {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  * missing source value for %s\n", m)
				}
			}

			missing, err := integrationScrubPreflightMissingSecrets(app.Locksmith, target)
			if err != nil {
				return err
			}
			if len(missing) > 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Migration completed, but scrub is still blocked due to missing required Locksmith secret(s):")
				for _, line := range missing {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s\n", line)
				}
				return fmt.Errorf("migrate incomplete: missing required Locksmith secret(s)")
			}

			removed, updatedFiles, err := app.Locksmith.ScrubIntegrationPlaintextTokens(target)
			if err != nil {
				return err
			}

			if len(removed) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No plaintext token fields found to scrub.")
				return nil
			}

			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed %d plaintext token field(s) across %d file(s).\n", len(removed), len(updatedFiles))
			for _, finding := range removed {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- [%s] %s (%s)\n", finding.Integration, finding.FilePath, finding.KeyPath)
			}

			aliasLines := integrationAliasSuggestionLines(removed, normalizedAliasShell("auto"))
			if len(aliasLines) > 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Suggested aliases (optional, shell-aware):")
				for _, line := range aliasLines {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s\n", line)
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Add one or more to your shell rc file to make Locksmith-backed usage easier to remember.")
			}

			return nil
		},
	}
}

func newIntegrationsScrubCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "scrub [integration|all]",
		Short: "Remove known plaintext token fields from integration config files",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "all"
			if len(args) == 1 {
				target = args[0]
			}

			missing, err := integrationScrubPreflightMissingSecrets(app.Locksmith, target)
			if err != nil {
				return err
			}
			if len(missing) > 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Scrub blocked to prevent auth lockout.")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Missing required Locksmith secret(s):")
				for _, line := range missing {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s\n", line)
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "After importing the secret(s), run scrub again.")
				return fmt.Errorf("scrub blocked: missing required Locksmith secret(s)")
			}

			removed, updatedFiles, err := app.Locksmith.ScrubIntegrationPlaintextTokens(target)
			if err != nil {
				return err
			}

			if len(removed) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No plaintext token fields found to scrub.")
				return nil
			}

			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed %d plaintext token field(s) across %d file(s).\n", len(removed), len(updatedFiles))
			for _, finding := range removed {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- [%s] %s (%s)\n", finding.Integration, finding.FilePath, finding.KeyPath)
			}

			aliasLines := integrationAliasSuggestionLines(removed, normalizedAliasShell("auto"))
			if len(aliasLines) > 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "")
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Suggested aliases (optional, shell-aware):")
				for _, line := range aliasLines {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "- %s\n", line)
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "Add one or more to your shell rc file to make Locksmith-backed usage easier to remember.")
			}
			return nil
		},
	}
}

func integrationDoctorNotes(target string) []string {
	normalized := strings.TrimSpace(strings.ToLower(target))
	if normalized != "" && normalized != "all" && normalized != "gh" {
		return nil
	}

	backend := detectGHAuthBackend()
	if backend == "keyring" {
		return []string{"gh auth appears to use keyring storage; no plaintext token is expected in gh config files."}
	}
	return nil
}

func detectGHAuthBackend() string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "gh", "auth", "status") // #nosec G204 // fixed command and args
	configureCmdLifecycle(cmd, 3*time.Second)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	return ghAuthBackendFromStatus(string(out))
}

func ghAuthBackendFromStatus(output string) string {
	if strings.Contains(strings.ToLower(output), "(keyring)") {
		return "keyring"
	}
	return ""
}

func integrationDoctorReport(ls *locksmith.Locksmith, target string, customPaths []string) ([]string, []locksmith.IntegrationPlaintextFinding, error) {
	targets := integrationDoctorTargets(target)
	summary := make([]string, 0, len(targets))
	findings := make([]locksmith.IntegrationPlaintextFinding, 0)

	for _, t := range targets {
		f, err := ls.FindIntegrationPlaintextTokensWithPaths(t, customPaths)
		if err != nil {
			return nil, nil, err
		}
		findings = append(findings, f...)

		if len(f) == 0 {
			summary = append(summary, fmt.Sprintf("%s: 0 plaintext token fields", t))
			continue
		}
		summary = append(summary, fmt.Sprintf("%s: %d plaintext token field(s)", t, len(f)))
	}

	return summary, findings, nil
}

func integrationDoctorTargets(target string) []string {
	normalized := strings.TrimSpace(strings.ToLower(target))
	if normalized == "" || normalized == "all" {
		targets := locksmith.SupportedIntegrationHardeningTargets()
		sort.Strings(targets)
		return targets
	}
	return []string{normalized}
}

func integrationAliasSuggestionLines(removed []locksmith.IntegrationPlaintextFinding, shellName string) []string {
	unique := make(map[string]struct{})
	for _, finding := range removed {
		name := strings.TrimSpace(strings.ToLower(finding.Integration))
		if name == "" {
			continue
		}
		unique[name] = struct{}{}
	}

	if len(unique) == 0 {
		return nil
	}

	integrations := make([]string, 0, len(unique))
	for name := range unique {
		integrations = append(integrations, name)
	}
	sort.Strings(integrations)

	lines := make([]string, 0, len(integrations))
	for _, name := range integrations {
		if cmd, ok := integrationExecAliasCommand(name, shellName); ok {
			lines = append(lines, cmd)
			continue
		}
		lines = append(lines, fmt.Sprintf("%s: no built-in 'locksmith exec %s' profile yet (configure in ~/.locksmith/config.yml if desired)", name, name))
	}

	return lines
}

func integrationScrubPreflightMissingSecrets(ls *locksmith.Locksmith, target string) ([]string, error) {
	findings, err := ls.FindIntegrationPlaintextTokens(target)
	if err != nil {
		return nil, err
	}
	if len(findings) == 0 {
		return nil, nil
	}

	listed, err := ls.List()
	if err != nil {
		return nil, fmt.Errorf("failed to list existing Locksmith secrets for scrub preflight: %w", err)
	}
	existing := make(map[string]struct{}, len(listed))
	for key := range listed {
		existing[key] = struct{}{}
	}

	locksmithPath := "locksmith"
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		locksmithPath = exe
	}

	return buildScrubPreflightLines(findings, existing, locksmithPath), nil
}

func buildScrubPreflightLines(findings []locksmith.IntegrationPlaintextFinding, existing map[string]struct{}, locksmithPath string) []string {
	lines := make([]string, 0)
	seenRequirements := make(map[string]struct{})

	for _, finding := range findings {
		name := strings.TrimSpace(strings.ToLower(finding.Integration))
		if name == "" {
			continue
		}

		field := integrationFindingField(finding.KeyPath)
		requiredKey, importHint, ok := integrationRequiredVaultSecret(name, field, locksmithPath)
		if !ok {
			continue
		}

		reqID := name + "|" + requiredKey
		if _, seen := seenRequirements[reqID]; seen {
			continue
		}
		seenRequirements[reqID] = struct{}{}

		if _, exists := existing[requiredKey]; exists {
			continue
		}

		lines = append(lines, fmt.Sprintf("%s field '%s' requires Locksmith key '%s'. Import first: %s", name, field, requiredKey, importHint))
	}

	sort.Strings(lines)
	return lines
}
