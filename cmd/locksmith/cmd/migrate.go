package cmd

import (
	"errors"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/migrate"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

var (
	migrateProject    string
	migrateDir        string
	migrateKeepSource bool
	migrateShred      bool
	migrateDryRun     bool
	migrateExpiresIn  string
)

var migrateCmd = &cobra.Command{
	Use:     "migrate [env-file]",
	GroupID: GroupCoreSecrets,
	Short:   "[Human-Interactive] Import plaintext .env into keychain, harden .gitignore, and optionally shred .env",
	Long: `One-command migration from a workspace plaintext .env file into Touch ID / TPM keychain storage.

Security & shredding contract (harmonized with 'locksmith agent migrate'):
  • Preview first with --dry-run [--json] (zero keychain writes, zero disk edits, zero secret values printed).
  • Confines reads to regular files inside the active workspace (rejects symlinks, >1MB files, and binaries fail-closed).
  • Never logs secret values; zeroizes all in-memory buffers immediately after import.
  • Single-session amortized batch write under namespace project/<repo>/<KEY>.
  • Enforces exact read-back value-equality verification before any source file shred.
  • Appends .env, .env.*, and !.env.example to .gitignore.
  • Default: retains .env on disk (--shred=false) so you can verify with 'locksmith list --details' or 'locksmith env'.
  • Pass --shred to zero-overwrite, sync, and unlink .env after verification (--keep-source always overrides --shred).`,
	Example: "  locksmith migrate .env --dry-run\n  locksmith migrate .env --dry-run --json\n  locksmith migrate .env\n  locksmith migrate .env --shred --project my-app --why\n  locksmith list --details && locksmith env",
	Args:    cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		defer resetMigrateFlags(cmd)

		envPath := ".env"
		if len(args) == 1 {
			envPath = args[0]
		}

		ttl := migrate.DefaultSecretTTL
		if migrateExpiresIn != "" {
			parsed, err := locksmith.ParseDuration(migrateExpiresIn)
			if err != nil {
				ffe := &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_INVALID_EXPIRES_IN",
					Summary:        "Invalid --expires-in duration value",
					RemediationCmd: "locksmith migrate .env --expires-in 30d",
					WhyOneLiner:    "Use a standard duration such as 24h, 30d, or 90d.",
					ExitCode:       1,
				}
				if renderErr := ffe.Render(cmd.ErrOrStderr(), jsonOutput, showWhy); renderErr != nil {
					return errors.Join(ffe, renderErr)
				}
				return ffe
			}
			ttl = parsed
		}

		// Harmonized shredding contract: non-destructive by default; --keep-source always wins fail-safely over --shred.
		explicitShred := cmd.Flags().Changed("shred") && migrateShred && !migrateKeepSource
		shredSource := migrateShred && !migrateKeepSource
		keepSource := !shredSource

		var store migrate.BatchStore
		if !migrateDryRun {
			adapter := &migrate.LocksmithAdapter{
				LS:                ls,
				RequireBiometrics: globalBiometricReqs && !nonInteractive,
			}
			if nonInteractive && globalBiometricReqs {
				adapter.RequireBiometrics = true
			}
			store = adapter
		}

		res, err := migrate.MigrateEnv(cmd.Context(), migrate.Options{
			WorkspaceRoot:     migrateDir,
			EnvFile:           envPath,
			ProjectName:       migrateProject,
			ShredSource:       shredSource,
			KeepSource:        keepSource,
			ExplicitShred:     explicitShred,
			DryRun:            migrateDryRun,
			NonInteractive:    nonInteractive,
			HasAmbientSession: migrate.HasAmbientSessionTicket(),
			ExpiresIn:         ttl,
			Store:             store,
		})
		if err != nil {
			var ffe *ux.FixForwardError
			if errors.As(err, &ffe) {
				if renderErr := ffe.Render(cmd.ErrOrStderr(), jsonOutput, showWhy); renderErr != nil {
					return errors.Join(ffe, renderErr)
				}
				return ffe
			}
			return err
		}

		if globalQuiet && !jsonOutput {
			return nil
		}
		return res.Render(cmd.OutOrStdout(), jsonOutput, showWhy)
	},
}

func resetMigrateFlags(cmd *cobra.Command) {
	migrateProject = ""
	migrateDir = "."
	migrateKeepSource = false
	migrateShred = false
	migrateDryRun = false
	migrateExpiresIn = ""
	defaults := [][2]string{
		{"project", ""},
		{"dir", "."},
		{"keep-source", "false"},
		{"shred", "false"},
		{"dry-run", "false"},
		{"expires-in", ""},
	}
	for _, d := range defaults {
		if f := cmd.Flags().Lookup(d[0]); f != nil {
			f.Changed = false
			if err := f.Value.Set(d[1]); err != nil {
				continue
			}
		}
	}
}

func init() {
	rootCmd.AddCommand(migrateCmd)
	migrateCmd.Flags().StringVar(&migrateProject, "project", "", "Project namespace under project/<name>/<KEY> (defaults to workspace directory name)")
	migrateCmd.Flags().StringVar(&migrateDir, "dir", ".", "Workspace root directory containing the .env file")
	migrateCmd.Flags().BoolVar(&migrateDryRun, "dry-run", false, "Preview parsed key names, target paths, and .gitignore changes without writing or shredding (never prints values)")
	migrateCmd.Flags().BoolVar(&migrateShred, "shred", false, "Zero-overwrite and unlink plaintext .env after read-back value-equality verification (default false; opt-in)")
	migrateCmd.Flags().BoolVar(&migrateKeepSource, "keep-source", false, "Explicitly keep plaintext .env on disk (always takes precedence over --shred)")
	migrateCmd.Flags().StringVar(&migrateExpiresIn, "expires-in", "", "Expiration duration for imported secrets (e.g., 30d, 90d)")
}
