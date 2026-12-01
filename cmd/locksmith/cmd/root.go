package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

const (
	GroupCoreSecrets = "core"
	GroupExecution   = "exec"
	GroupPlugins     = "plugins"
	GroupIdentity    = "identity"
	GroupDiagnostics = "diagnostics"
)

const biometricNonInteractiveWhy = "Run 'locksmith step-up' to pre-warm a 300s biometric lease, or use MCP 'locksmith_checkout_lease' for opaque agent leases."

var (
	ls                  *locksmith.Locksmith
	cfg                 *locksmith.Config
	globalBiometricReqs bool
	nonInteractive      bool
	showWhy             bool
	globalQuiet         bool
)

func shouldSkipVaultInit(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	switch cmd.Name() {
	case "doctor", "version", "help", "completion", "policy":
		return true
	case "manifest", "validate":
		if cmd.Parent() != nil && cmd.Parent().Name() == "policy" {
			return true
		}
	case "status", "health", "stop", "gc":
		if cmd.Parent() != nil && cmd.Parent().Name() == "daemon" {
			return true
		}
	case "step-up":
		if stepUpStatus || stepUpRevoke || stepUpVerify != "" {
			return true
		}
	case "migrate":
		if migrateDryRun {
			return true
		}
	}
	return false
}

var rootCmd = &cobra.Command{
	Use:           "locksmith",
	Short:         "A hardware-bound biometric credential manager",
	Long:          "Locksmith is a hardware-bound biometric credential manager, sovereign SPIFFE CA, and zero-exposure UB-MCP-v1 server.\n\nExecution model cues:\n  • FD-3 memory slice (zero env vars): locksmith slice / locksmith run --slice\n  • Environment variables:             locksmith run / locksmith env / locksmith exec\n  • [Agent-Safe]: safe for autonomous subagents (zero Touch ID storms / opaque handles)\n  • [Human-Interactive]: requires developer presence or an active biometric lease",
	Version:       locksmith.Version,
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Read-only diagnostic, dry-run, lease-status, and version commands must never trigger Touch ID or keychain init.
		if shouldSkipVaultInit(cmd) {
			return nil
		}

		// Initialize Config
		if cfg == nil {
			var err error
			cfg, err = locksmith.LoadConfig()
			if err != nil {
				return fmt.Errorf("error loading config: %w", err)
			}
		}

		globalBiometricReqs = cfg.Auth.RequireBiometrics

		// Initialize Locksmith
		if ls == nil {
			if initTestHarnessLocksmith(cfg) {
				return nil
			}
			opts := locksmith.Options{
				RequireBiometrics: !nonInteractive,
				OnlyCached:        nonInteractive,
				PromptMessage:     cfg.Auth.PromptMessage,
			}
			var err error
			ls, err = locksmith.NewWithOptions(opts)
			if err != nil {
				if nonInteractive {
					return &ux.FixForwardError{
						Tool:           "locksmith",
						Code:           "ERR_BIOMETRIC_INTERACTION_REQUIRED",
						Summary:        "Interactive biometric prompt blocked in --non-interactive mode.",
						RemediationCmd: "locksmith step-up",
						WhyOneLiner:    biometricNonInteractiveWhy,
						DeepWhy:        "Headless subagents must never block on interactive Touch ID prompts across parallel worktrees. Pre-warm a 300s biometric lease via `locksmith step-up` or check out an opaque handle via MCP `locksmith_checkout_lease`.",
						References:     []string{"UB-CLI-v2#multi-agent-concurrency"},
						ExitCode:       82,
					}
				}
				return fmt.Errorf("error initializing locksmith: %w", err)
			}
			ls.Config = cfg
		} else {
			// Apply config to injected test double
			ls.Options.RequireBiometrics = globalBiometricReqs && !nonInteractive
			ls.Options.OnlyCached = nonInteractive
			ls.Options.PromptMessage = cfg.Auth.PromptMessage
			ls.Config = cfg
		}

		return nil
	},
}

func Execute(v string) {
	if v != "" {
		rootCmd.Version = v
	}
	// If run as git-credential-locksmith, insert "credential" subcommand argument
	if filepath.Base(os.Args[0]) == "git-credential-locksmith" {
		if len(os.Args) < 2 || os.Args[1] != "credential" {
			newArgs := make([]string, 0, len(os.Args)+1)
			newArgs = append(newArgs, os.Args[0], "credential")
			newArgs = append(newArgs, os.Args[1:]...)
			os.Args = newArgs
		}
	}
	// If run as docker-credential-locksmith, insert "docker-cred" subcommand argument
	if filepath.Base(os.Args[0]) == "docker-credential-locksmith" {
		if len(os.Args) < 2 || os.Args[1] != "docker-cred" {
			newArgs := make([]string, 0, len(os.Args)+1)
			newArgs = append(newArgs, os.Args[0], "docker-cred")
			newArgs = append(newArgs, os.Args[1:]...)
			os.Args = newArgs
		}
	}
	if err := rootCmd.Execute(); err != nil {
		asJSON := jsonOutput || hasJSONFlag(os.Args[1:])
		code := ux.RenderError(rootCmd.ErrOrStderr(), err, ux.RenderErrorOptions{
			AsJSON:  asJSON,
			ShowWhy: showWhy,
			Quiet:   globalQuiet,
		})
		os.Exit(code)
	}
}

func hasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" || a == "--json=true" {
			return true
		}
	}
	return false
}

// cleanFlagUsages strips noisy pflag `[=true|false]` boolean annotations and realigns columns cleanly.
func cleanFlagUsages(raw string) string {
	lines := strings.Split(raw, "\n")
	type parsedRow struct {
		left  string
		right string
		split bool
	}
	rows := make([]parsedRow, len(lines))
	maxLeft := 0
	for i, line := range lines {
		cleaned := strings.ReplaceAll(line, "[=true|false]", "")
		trimmed := strings.TrimRight(cleaned, " ")
		if trimmed == "" {
			rows[i] = parsedRow{left: ""}
			continue
		}
		// Split flag spec from description at first run of >=2 spaces after the leading indent.
		leadSpaces := len(trimmed) - len(strings.TrimLeft(trimmed, " "))
		rest := trimmed[leadSpaces:]
		sepIdx := strings.Index(rest, "  ")
		if sepIdx > 0 {
			left := trimmed[:leadSpaces+sepIdx]
			right := strings.TrimLeft(rest[sepIdx:], " ")
			if len(left) > maxLeft {
				maxLeft = len(left)
			}
			rows[i] = parsedRow{left: left, right: right, split: true}
		} else {
			rows[i] = parsedRow{left: trimmed}
		}
	}
	var out strings.Builder
	for i, r := range rows {
		if i > 0 {
			out.WriteByte('\n')
		}
		if r.split {
			pad := maxLeft - len(r.left) + 3
			if pad < 2 {
				pad = 2
			}
			out.WriteString(r.left)
			out.WriteString(strings.Repeat(" ", pad))
			out.WriteString(r.right)
		} else {
			out.WriteString(r.left)
		}
	}
	return out.String()
}

const cleanUsageTemplate = `Usage:{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if gt (len .Aliases) 0}}

Aliases:
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

Examples:
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}{{$cmds := .Commands}}{{if eq (len .Groups) 0}}

Available Commands:{{range $cmds}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{else}}{{range $group := .Groups}}

{{.Title}}:{{range $cmds}}{{if (and (eq .GroupID $group.ID) (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if not .AllChildCommandsHaveGroup}}

Additional Commands:{{range $cmds}}{{if (and (eq .GroupID "") (or .IsAvailableCommand (eq .Name "help")))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

Flags:
{{cleanFlagUsages .LocalFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

Global Flags:
{{cleanFlagUsages .InheritedFlags.FlagUsages | trimTrailingWhitespaces}}{{end}}{{if .HasHelpSubCommands}}

Additional help topics:{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

Use "{{.CommandPath}} [command] --help" for more information about a command.{{end}}
`

var versionCmd = &cobra.Command{
	Use:     "version",
	GroupID: GroupDiagnostics,
	Short:   "[Agent-Safe] Print locksmith version and build provenance",
	RunE: func(cmd *cobra.Command, args []string) error {
		info := locksmith.GetVersionInfo(rootCmd.Version)
		if jsonOutput {
			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			return enc.Encode(info)
		}
		if globalQuiet {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), info.Version)
			return err
		}
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "locksmith version %s\n", info.Version)
		return err
	},
}

func init() {
	cobra.AddTemplateFunc("cleanFlagUsages", cleanFlagUsages)
	rootCmd.SetUsageTemplate(cleanUsageTemplate)

	rootCmd.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "ERR_INVALID_USAGE",
			Summary:        err.Error(),
			RemediationCmd: fmt.Sprintf("%s --help", cmd.CommandPath()),
			WhyOneLiner:    "Run the command with --help to inspect valid flags and usage.",
			ExitCode:       2,
		}
	})

	rootCmd.AddGroup(
		&cobra.Group{ID: GroupCoreSecrets, Title: "Core Secrets"},
		&cobra.Group{ID: GroupExecution, Title: "Execution & Injection"},
		&cobra.Group{ID: GroupPlugins, Title: "Workstation Plugins"},
		&cobra.Group{ID: GroupIdentity, Title: "Identity, CA & Leases"},
		&cobra.Group{ID: GroupDiagnostics, Title: "Agent MCP, UI & Diagnostics"},
	)

	rootCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "Emit machine-readable JSON output")
	rootCmd.PersistentFlags().BoolVarP(&globalQuiet, "quiet", "q", false, "Suppress non-essential informational output")
	rootCmd.PersistentFlags().BoolVar(&nonInteractive, "non-interactive", false, "Prevent interactive prompts; exit 82 if authentication required")
	rootCmd.PersistentFlags().BoolVar(&showWhy, "why", false, "Show progressive disclosure explanation, threat model, and references")

	rootCmd.AddCommand(versionCmd)
}
