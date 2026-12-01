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
	Short:   "[Human-Interactive] Import plaintext .env into keychain, harden .gitignore, and shred .env",
	Long: `One-command migration from a workspace plaintext .env file into Touch ID / TPM keychain storage.

Security & shredding contract (harmonized with 'locksmith agent migrate'):
  • Preview first with --dry-run [--json] (zero keychain writes, zero disk edits, zero secret values printed).
  • Opens .env strictly via os.OpenRoot(workspaceRoot) + Lstat (rejects symlinks fail-closed).
  • Enforces a strict 1MB cap and rejects binary files.
  • Never logs secret values; zeroizes all in-memory buffers via slice.ExplicitBzero.
  • Single-session amortized batch write under namespace project/<repo>/<KEY>.
  • Enforces read-back verification (store.Exists) before any source file shred.
  • Appends .env, .env.*, and !.env.example to .gitignore.
  • Zero-overwrites, syncs, and unlinks .env when --shred=true (default); pass --keep-source or --shred=false to retain .env.`,
	Example: "  locksmith migrate .env --dry-run\n  locksmith migrate .env --dry-run --json\n  locksmith migrate .env\n  locksmith migrate .env --project my-app --why\n  locksmith migrate .env --json --keep-source",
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

		// Harmonized shredding contract: --keep-source always wins fail-safely over --shred.
		keepSource := migrateKeepSource || !migrateShred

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
			KeepSource:        keepSource,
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
	migrateShred = true
	migrateDryRun = false
	migrateExpiresIn = ""
	defaults := [][2]string{
		{"project", ""},
		{"dir", "."},
		{"keep-source", "false"},
		{"shred", "true"},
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
	migrateCmd.Flags().BoolVar(&migrateShred, "shred", true, "Zero-overwrite and unlink plaintext .env after read-back vault verification (set --shred=false or --keep-source to retain)")
	migrateCmd.Flags().BoolVar(&migrateKeepSource, "keep-source", false, "Keep plaintext .env on disk instead of securely shredding it (takes precedence over --shred)")
	migrateCmd.Flags().StringVar(&migrateExpiresIn, "expires-in", "", "Expiration duration for imported secrets (e.g., 30d, 90d)")
}
