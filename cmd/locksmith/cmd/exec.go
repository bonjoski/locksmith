package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func newExecCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "exec <integration> [--] [args...]",
		GroupID: GroupExecution,
		Short:   "[Human-Interactive] Run a configured integration command with env-var secrets",
		Long: `Run a configured integration command with Locksmith-backed environment variables.

Built-in integrations:
  - gh   (injects GH_TOKEN from locksmith://github/gh/token)
  - glab (injects GITLAB_TOKEN from locksmith://gitlab/glab/token)

You can override or define integration profiles in ~/.locksmith/config.yml under "integrations".`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			integrationName := args[0]
			childArgs := []string{}
			if len(args) > 1 {
				childArgs = args[1:]
			}

			exitCode, err := app.Locksmith.RunIntegration(integrationName, childArgs)
			if err != nil {
				return fmt.Errorf("failed to execute integration '%s': %w", integrationName, err)
			}

			exit := app.ExitFunc
			if exit == nil {
				exit = os.Exit
			}
			exit(exitCode)
			return nil
		},
	}
}
