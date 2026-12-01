package cmd

import (
	"encoding/json"
	"fmt"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

var (
	doctorWorkstation bool
	doctorHomeDir     string
)

var doctorCmd = &cobra.Command{
	Use:           "doctor",
	GroupID:       GroupDiagnostics,
	Short:         "[Agent-Safe] Audit workstation credential hygiene, enclave, entitlements, and sockets",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer func() {
			doctorHomeDir = ""
			doctorWorkstation = true
		}()

		// Backwards-compatible v1 JSON contract for downstream callers (e.g., stoneward assure)
		// invoking `locksmith doctor --workstation --json`, which unmarshal `passed` as a bool.
		if jsonOutput && cmd.Flags().Changed("workstation") && doctorWorkstation {
			wsReport, err := locksmith.RunWorkstationDoctor(doctorHomeDir)
			if err != nil {
				return err
			}
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if encErr := enc.Encode(wsReport); encErr != nil {
				return encErr
			}
			if !wsReport.Passed {
				summary := fmt.Sprintf("Workstation hygiene audit detected %d finding(s)", len(wsReport.Findings))
				code := "LOCKSMITH_DOCTOR_FAILED"
				remediation := "locksmith doctor --json"
				if len(wsReport.Findings) > 0 {
					first := wsReport.Findings[0]
					code = first.RuleID
					summary = fmt.Sprintf("Workstation hygiene audit detected %d finding(s): %s", len(wsReport.Findings), first.Summary)
					remediation = first.RemediationCmd
				}
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           code,
					Summary:        summary,
					RemediationCmd: remediation,
					WhyOneLiner:    "Plaintext SSH keys, cloud/package dotfiles, permissive sockets, or shell history secrets expose credentials to local processes and AI agents.",
					ExitCode:       1,
					Rendered:       true,
				}
			}
			return nil
		}

		report, err := locksmith.RunDoctor(locksmith.DoctorOptions{
			HomeDir:        doctorHomeDir,
			NonInteractive: nonInteractive,
		})
		if err != nil {
			return err
		}

		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if encErr := enc.Encode(report); encErr != nil {
				return encErr
			}
		} else if !globalQuiet || !report.Healthy {
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Locksmith Workstation & Enclave Doctor (%s)\n", report.Platform)
			fmt.Fprintln(out, "=====================================================")
			fmt.Fprintf(out, "Home Directory: %s\n", report.HomeDir)
			fmt.Fprintf(out, "Summary:        %d passed, %d warning(s), %d failed, %d skipped (%d checks)\n\n",
				report.Passed, report.Warnings, report.Failures, report.Skipped, report.ChecksRun)

			for _, chk := range report.Checks {
				fmt.Fprintf(out, "  [%-7s] %-12s %-30s %s\n", chk.Status, chk.Category, chk.ID, chk.Details)
				if chk.Recommendation != "" && chk.Status != locksmith.StatusPass {
					fmt.Fprintf(out, "            Fix: %s\n", chk.Recommendation)
				}
			}

			if len(report.Findings) > 0 {
				fmt.Fprintf(out, "\nFindings (%d detected; 0 raw secrets displayed):\n", len(report.Findings))
				for _, f := range report.Findings {
					fmt.Fprintf(out, "  - [%s] %s (%s): %s\n", f.Severity, f.RuleID, f.FilePath, f.Summary)
					if f.Location != "" {
						fmt.Fprintf(out, "      Location: %s\n", f.Location)
					}
					if f.ValueSHA256 != "" {
						fmt.Fprintf(out, "      SHA-256:  %s...\n", f.ValueSHA256)
					}
					fmt.Fprintf(out, "      Fix:      %s\n", f.RemediationCmd)
				}
			}
		}

		if !report.Healthy {
			summary := fmt.Sprintf("Doctor audit detected %d failing check(s)", report.Failures)
			code := "LOCKSMITH_DOCTOR_FAILED"
			remediation := "locksmith doctor --json"
			if len(report.Findings) > 0 {
				first := report.Findings[0]
				code = first.RuleID
				summary = fmt.Sprintf("Workstation hygiene audit detected %d finding(s): %s", len(report.Findings), first.Summary)
				remediation = first.RemediationCmd
			}
			return &ux.FixForwardError{
				Tool:           "locksmith",
				Code:           code,
				Summary:        summary,
				RemediationCmd: remediation,
				WhyOneLiner:    "Plaintext SSH keys, cloud/package dotfiles, permissive sockets, or shell history secrets expose credentials to local processes and AI agents.",
				ExitCode:       1,
				Rendered:       jsonOutput, // Keep --json stdout/stderr clean when JSON report was already emitted
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(doctorCmd)
	doctorCmd.Flags().BoolVar(&doctorWorkstation, "workstation", true, "Run consolidated workstation credential hygiene and local readiness checks")
	doctorCmd.Flags().StringVar(&doctorHomeDir, "home", "", "Override target home directory to audit")
}
