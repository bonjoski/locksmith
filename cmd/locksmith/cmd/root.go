package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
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

const biometricNonInteractiveWhy = "Run 'locksmith step-up --status' or 'locksmith daemon start' (300s amortized lease) over a local TTY; headless/SSH/CI agents should use opaque 'locksmith slice' or MCP 'locksmith_checkout_lease'."

var (
	skipVaultRootCmds = map[string]bool{
		"doctor": true, "version": true, "help": true, "completion": true, "policy": true,
	}
	skipVaultSubCmds = map[string]bool{
		"policy:manifest": true, "policy:validate": true,
		"daemon:status": true, "daemon:health": true, "daemon:stop": true, "daemon:gc": true,
		"agent:status": true, "agent:health": true, "agent:stop": true, "agent:gc": true, "agent:env": true,
	}
)

func getFlagBool(cmd *cobra.Command, name string) bool {
	v, err := cmd.Flags().GetBool(name)
	return err == nil && v
}

func getFlagString(cmd *cobra.Command, name string) string {
	v, err := cmd.Flags().GetString(name)
	if err != nil {
		return ""
	}
	return v
}

func shouldSkipVaultInit(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	if skipVaultRootCmds[cmd.Name()] {
		return true
	}
	if cmd.Parent() != nil && skipVaultSubCmds[cmd.Parent().Name()+":"+cmd.Name()] {
		return true
	}
	switch cmd.Name() {
	case "step-up":
		status := getFlagBool(cmd, "status")
		revoke := getFlagBool(cmd, "revoke")
		verify := getFlagString(cmd, "verify")
		return status || revoke || verify != ""
	case "migrate":
		return getFlagBool(cmd, "dry-run")
	default:
		return false
	}
}

func (a *App) ensureLocksmithInitialized(epvpPol epvp.Policy, epvpActive bool) error {
	if a.Locksmith != nil {
		a.Locksmith.Options.RequireBiometrics = a.BiometricReqs && !a.NonInteractive
		a.Locksmith.Options.OnlyCached = a.NonInteractive
		a.Locksmith.Options.PromptMessage = a.Config.Auth.PromptMessage
		a.Locksmith.Config = a.Config
		if epvpActive {
			a.Locksmith.Options.SecretNameChecker = makeSecretPolicyChecker(epvpPol)
		}
		return nil
	}
	if a.InitTestHarness != nil && a.InitTestHarness(a) {
		if epvpActive && a.Locksmith != nil {
			a.Locksmith.Options.SecretNameChecker = makeSecretPolicyChecker(epvpPol)
		}
		return nil
	}
	opts := locksmith.Options{
		RequireBiometrics: !a.NonInteractive,
		OnlyCached:        a.NonInteractive,
		PromptMessage:     a.Config.Auth.PromptMessage,
	}
	var err error
	a.Locksmith, err = locksmith.NewWithOptions(opts)
	if err != nil {
		if a.NonInteractive {
			return &ux.FixForwardError{ // #nosec G101 -- static error metadata, not a credential
				Tool:           "locksmith",
				Code:           "ERR_BIOMETRIC_INTERACTION_REQUIRED",
				Summary:        "Interactive biometric prompt blocked in --non-interactive mode.",
				RemediationCmd: "locksmith step-up",
				WhyOneLiner:    biometricNonInteractiveWhy,
				DeepWhy:        "Headless SSH, CI, and parallel subagent sessions must never block on interactive Touch ID prompts across parallel worktrees. Check lease TTL with `locksmith step-up --status`, start the 300s amortized lease daemon via `locksmith daemon start` on a local TTY, or use opaque `locksmith slice` / MCP `locksmith_checkout_lease`.",
				References:     []string{"UB-CLI-v2#multi-agent-concurrency"},
				ExitCode:       82,
			}
		}
		return fmt.Errorf("error initializing locksmith: %w", err)
	}
	a.Locksmith.Config = a.Config
	if epvpActive {
		a.Locksmith.Options.SecretNameChecker = makeSecretPolicyChecker(epvpPol)
	}
	return nil
}

func (a *App) persistentPreRunE(cmd *cobra.Command, args []string) error {
	var (
		epvpPol    epvp.Policy
		epvpActive bool
	)
	if !isPolicyExemptCobraCmd(cmd) {
		var envErr error
		epvpPol, epvpActive, envErr = epvp.LoadFromEnv()
		if envErr != nil {
			return newInvalidPolicyFixForward(envErr)
		}
		if epvpActive {
			if err := enforceSecretPolicyForCommand(cmd, args, epvpPol); err != nil {
				return err
			}
		}
	}

	// Read-only diagnostic, dry-run, lease-status, and version commands must never trigger Touch ID or keychain init.
	if shouldSkipVaultInit(cmd) {
		return nil
	}

	if a.Config == nil {
		var err error
		a.Config, err = locksmith.LoadConfig()
		if err != nil {
			return fmt.Errorf("error loading config: %w", err)
		}
	}
	a.BiometricReqs = a.Config.Auth.RequireBiometrics
	return a.ensureLocksmithInitialized(epvpPol, epvpActive)
}

var registerTemplateFuncsOnce sync.Once

// NewRootCmd constructs a self-contained root Cobra command bound to app.
func NewRootCmd(app *App) *cobra.Command {
	if app == nil {
		app = NewApp(locksmith.Version)
	}
	if app.Version == "" {
		app.Version = locksmith.Version
	}

	registerTemplateFuncsOnce.Do(func() {
		cobra.AddTemplateFunc("cleanFlagUsages", cleanFlagUsages)
	})

	root := &cobra.Command{
		Use:               "locksmith",
		Short:             "A hardware-bound biometric credential manager",
		Long:              "Locksmith is a hardware-bound biometric credential manager, sovereign SPIFFE CA, and zero-exposure UB-MCP-v1 server.\n\nSafety tiers & execution cues:\n  • [Agent-Safe: Opaque]   Zero raw secret stdout (`list`, `exists`, `slice`, `doctor`, `daemon`, `mcp`, `agent`)\n  • [Plugin: Raw-Stdout]   Native tool helpers emitting credentials to stdout (`aws-creds`, `kube-token`, `docker-cred`, `credential`)\n  • [Human-Interactive]    Requires developer presence / local TTY or active `locksmith step-up` biometric lease",
		Example:           "  locksmith doctor --json\n  locksmith exists OPENAI_API_KEY --json\n  locksmith slice OPENAI_API_KEY -- <your-cmd>\n  locksmith migrate .env --dry-run",
		Version:           app.Version,
		SilenceUsage:      true,
		SilenceErrors:     true,
		PersistentPreRunE: app.persistentPreRunE,
	}

	root.SetUsageTemplate(cleanUsageTemplate)
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "ERR_INVALID_USAGE",
			Summary:        err.Error(),
			RemediationCmd: fmt.Sprintf("%s --help", cmd.CommandPath()),
			WhyOneLiner:    "Run the command with --help to inspect valid flags and usage.",
			ExitCode:       2,
		}
	})

	root.AddGroup(
		&cobra.Group{ID: GroupCoreSecrets, Title: "Core Secrets"},
		&cobra.Group{ID: GroupExecution, Title: "Execution & Injection"},
		&cobra.Group{ID: GroupPlugins, Title: "Workstation Plugins"},
		&cobra.Group{ID: GroupIdentity, Title: "Identity, CA & Leases"},
		&cobra.Group{ID: GroupDiagnostics, Title: "Agent MCP, UI & Diagnostics"},
	)

	root.PersistentFlags().BoolVar(&app.JSONOutput, "json", false, "Emit machine-readable JSON output")
	root.PersistentFlags().BoolVarP(&app.Quiet, "quiet", "q", false, "Suppress non-essential informational output")
	root.PersistentFlags().BoolVar(&app.NonInteractive, "non-interactive", false, "Prevent interactive prompts; exit 82 if authentication required")
	root.PersistentFlags().BoolVar(&app.ShowWhy, "why", false, "Show progressive disclosure explanation, threat model, and references")

	root.AddCommand(
		newAddCmd(app),
		newAgentCmd(app),
		newAWSCredsCmd(app),
		newCACmd(app),
		newCockpitCmd(app),
		newCredentialCmd(app),
		newDaemonCmd(app),
		newDeleteCmd(app),
		newDockerBuildCmd(app),
		newDockerCredCmd(app),
		newDoctorCmd(app),
		newEnvCmd(app),
		newExecCmd(app),
		newExistsCmd(app),
		newGetCmd(app),
		newGitSignCmd(app),
		newIntegrationsCmd(app),
		newKubeTokenCmd(app),
		newListCmd(app),
		newMCPCmd(app),
		newMigrateCmd(app),
		newPinentryCmd(app),
		newPolicyCmd(app),
		newRotateCmd(app),
		newRunCmd(app),
		newSignAssertionCmd(app),
		newSliceCmd(app),
		newStepUpCmd(app),
		newTokenCmd(app),
		newVersionCmd(app),
	)

	return root
}

func Execute(v string) {
	app := NewApp(v)
	root := NewRootCmd(app)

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
	if err := startupPolicyPreflight(os.Args[1:]); err != nil {
		asJSON := app.JSONOutput || hasJSONFlag(os.Args[1:])
		code := ux.RenderError(root.ErrOrStderr(), err, ux.RenderErrorOptions{
			AsJSON:  asJSON,
			ShowWhy: app.ShowWhy,
			Quiet:   app.Quiet,
		})
		os.Exit(code)
	}
	if err := root.Execute(); err != nil {
		asJSON := app.JSONOutput || hasJSONFlag(os.Args[1:])
		code := ux.RenderError(root.ErrOrStderr(), err, ux.RenderErrorOptions{
			AsJSON:  asJSON,
			ShowWhy: app.ShowWhy,
			Quiet:   app.Quiet,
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

func newVersionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "version",
		GroupID: GroupDiagnostics,
		Short:   "[Agent-Safe: Opaque] Print locksmith version and build provenance",
		RunE: func(cmd *cobra.Command, args []string) error {
			info := locksmith.GetVersionInfo(app.Version)
			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}
			if app.Quiet {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), info.Version)
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "locksmith version %s\n", info.Version)
			return err
		},
	}
}
