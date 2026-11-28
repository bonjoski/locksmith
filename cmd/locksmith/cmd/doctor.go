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
	doctorJSON        bool
	doctorHomeDir     string
)

var doctorCmd = &cobra.Command{
	Use:           "doctor",
	Short:         "Audit local workstation credential hygiene (SSH keys, dotfiles, MCP configs, shell histories)",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Default to workstation hygiene audit when invoked directly or with --workstation
		report, err := locksmith.RunWorkstationDoctor(doctorHomeDir)
		if err != nil {
			return err
		}

		if doctorJSON {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			if encErr := enc.Encode(report); encErr != nil {
				return encErr
			}
		} else {
			out := cmd.OutOrStdout()
			fmt.Fprintln(out, "Locksmith Workstation Credential Hygiene Report")
			fmt.Fprintln(out, "===============================================")
			fmt.Fprintf(out, "Home Directory: %s\n", report.HomeDir)
			fmt.Fprintf(out, "Checks Passed:  %d/%d\n", report.ChecksPassed, report.ChecksRun)
			if len(report.Findings) == 0 {
				fmt.Fprintln(out, "Status:         PASS (0 workstation credential hygiene findings)")
			} else {
				fmt.Fprintf(out, "Status:         FAIL (%d finding(s) detected; 0 raw secrets displayed)\n\n", len(report.Findings))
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

		if !report.Passed {
			first := report.Findings[0]
			return &ux.FixForwardError{
				Tool:           "locksmith",
				Code:           first.RuleID,
				Summary:        fmt.Sprintf("Workstation hygiene audit detected %d finding(s): %s", len(report.Findings), first.Summary),
				RemediationCmd: first.RemediationCmd,
				WhyOneLiner:    "Plaintext SSH keys, cloud/package dotfiles, or shell history secrets expose credentials to local processes and AI agents.",
				ExitCode:       1,
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(doctorCmd)
	doctorCmd.Flags().BoolVar(&doctorWorkstation, "workstation", true, "Run consolidated workstation credential hygiene checks")
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "Emit structured JSON report (zero raw secrets)")
	doctorCmd.Flags().StringVar(&doctorHomeDir, "home", "", "Override target home directory to audit")
}
