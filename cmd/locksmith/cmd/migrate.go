package cmd

import (
	"errors"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/migrate"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

type migrateOptions struct {
	project    string
	dir        string
	keepSource bool
	shred      bool
	dryRun     bool
	expiresIn  string
}

func resolveMigrateTTL(app *App, cmd *cobra.Command, raw string) (time.Duration, error) {
	if raw == "" {
		return migrate.DefaultSecretTTL, nil
	}
	parsed, err := locksmith.ParseDuration(raw)
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "LOCKSMITH_INVALID_EXPIRES_IN",
			Summary:        "Invalid --expires-in duration value",
			RemediationCmd: "locksmith migrate .env --expires-in 30d",
			WhyOneLiner:    "Use a standard duration such as 24h, 30d, or 90d.",
			ExitCode:       1,
		}
		if renderErr := ffe.Render(cmd.ErrOrStderr(), app.JSONOutput, app.ShowWhy); renderErr != nil {
			return 0, errors.Join(ffe, renderErr)
		}
		return 0, ffe
	}
	return parsed, nil
}

func runMigrateCmd(app *App, opts *migrateOptions, cmd *cobra.Command, args []string) error {
	envPath := ".env"
	if len(args) == 1 {
		envPath = args[0]
	}
	ttl, err := resolveMigrateTTL(app, cmd, opts.expiresIn)
	if err != nil {
		return err
	}
	// Harmonized shredding contract: non-destructive by default; --keep-source always wins fail-safely over --shred.
	explicitShred := cmd.Flags().Changed("shred") && opts.shred && !opts.keepSource
	shredSource := opts.shred && !opts.keepSource
	keepSource := !shredSource

	var store migrate.BatchStore
	if !opts.dryRun {
		adapter := &migrate.LocksmithAdapter{
			LS:                app.Locksmith,
			RequireBiometrics: app.BiometricReqs && !app.NonInteractive,
		}
		if app.NonInteractive && app.BiometricReqs {
			adapter.RequireBiometrics = true
		}
		store = adapter
	}
	res, err := migrate.MigrateEnv(cmd.Context(), migrate.Options{
		WorkspaceRoot:     opts.dir,
		EnvFile:           envPath,
		ProjectName:       opts.project,
		ShredSource:       shredSource,
		KeepSource:        keepSource,
		ExplicitShred:     explicitShred,
		DryRun:            opts.dryRun,
		NonInteractive:    app.NonInteractive,
		HasAmbientSession: migrate.HasAmbientSessionTicket(),
		ExpiresIn:         ttl,
		Store:             store,
	})
	if err != nil {
		if ffe, ok := errors.AsType[*ux.FixForwardError](err); ok {
			if renderErr := ffe.Render(cmd.ErrOrStderr(), app.JSONOutput, app.ShowWhy); renderErr != nil {
				return errors.Join(ffe, renderErr)
			}
			return ffe
		}
		return err
	}
	if app.Quiet && !app.JSONOutput {
		return nil
	}
	return res.Render(cmd.OutOrStdout(), app.JSONOutput, app.ShowWhy)
}

func newMigrateCmd(app *App) *cobra.Command {
	opts := &migrateOptions{}
	cmd := &cobra.Command{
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
			return runMigrateCmd(app, opts, cmd, args)
		},
	}
	cmd.Flags().StringVar(&opts.project, "project", "", "Project namespace under project/<name>/<KEY> (defaults to workspace directory name)")
	cmd.Flags().StringVar(&opts.dir, "dir", ".", "Workspace root directory containing the .env file")
	cmd.Flags().BoolVar(&opts.dryRun, "dry-run", false, "Preview parsed key names, target paths, and .gitignore changes without writing or shredding (never prints values)")
	cmd.Flags().BoolVar(&opts.shred, "shred", false, "Zero-overwrite and unlink plaintext .env after read-back value-equality verification (default false; opt-in)")
	cmd.Flags().BoolVar(&opts.keepSource, "keep-source", false, "Explicitly keep plaintext .env on disk (always takes precedence over --shred)")
	cmd.Flags().StringVar(&opts.expiresIn, "expires-in", "", "Expiration duration for imported secrets (e.g., 30d, 90d)")
	return cmd
}
