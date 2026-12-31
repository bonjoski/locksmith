package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

func newRunCmd(app *App) *cobra.Command {
	var envFile string
	var sliceKey string
	cmd := &cobra.Command{
		Use:     "run [--env-file <path>] [--slice [secret-key]] [--] <command> [args...]",
		GroupID: GroupExecution,
		Short:   "[Human-Interactive] Execute a command with env-var secrets (or FD-3 with --slice)",
		Long: `Execute a command with secrets injected into its environment or inherited memory slice.
Secrets can be specified in the environment or an env file.

Memory Slicing (--slice):
  Injects credentials via an anonymous inherited file descriptor (FD 3) instead of
  setting plaintext environment variables, eliminating memory scraping and /proc/<pid>/environ exposure.

  e.g.:
    locksmith run --slice my-secret-key -- python3 -c "import os; print(os.fdopen(int(os.environ['LOCKSMITH_FD'])).read())"
    locksmith run --slice --env-file .env -- my-agent`,
		Args: cobra.MinimumNArgs(1),
		PreRun: func(cmd *cobra.Command, args []string) {
			if app.Locksmith != nil && app.Locksmith.Options.AuditIdentity == "" {
				app.Locksmith.Options.AuditIdentity = "cli:run"
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			var exitCode int
			var err error

			if sliceKey != "" {
				dashIdx := cmd.ArgsLenAtDash()
				var effectiveSliceKey string
				var commandArgs []string

				if sliceKey == "true" {
					if dashIdx > 0 {
						effectiveSliceKey = args[0]
						commandArgs = args[dashIdx:]
					} else {
						effectiveSliceKey = ""
						commandArgs = args
					}
				} else {
					effectiveSliceKey = sliceKey
					if dashIdx > 0 {
						commandArgs = args[dashIdx:]
					} else {
						commandArgs = args
					}
				}

				if len(commandArgs) == 0 {
					return cmd.Help()
				}

				exitCode, err = app.Locksmith.RunSlice(commandArgs, effectiveSliceKey, envFile)
			} else {
				exitCode, err = app.Locksmith.Run(args, envFile)
			}

			if err != nil {
				return err
			}

			// Exit with the child process exit code
			exit := app.ExitFunc
			if exit == nil {
				exit = os.Exit
			}
			exit(exitCode)
			return nil
		},
	}
	cmd.Flags().StringVarP(&envFile, "env-file", "f", "", "Path to an environment file")
	cmd.Flags().StringVar(&sliceKey, "slice", "", "Pass secrets via inherited file descriptor (FD 3) instead of plaintext environment variables")
	cmd.Flags().Lookup("slice").NoOptDefVal = "true"
	return cmd
}
