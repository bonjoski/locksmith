package cmd

import (
	"os"

	"github.com/spf13/cobra"
)

func newSliceCmd(app *App) *cobra.Command {
	var envFile string
	cmd := &cobra.Command{
		Use:     "slice [secret-key] [--] <command> [args...]",
		GroupID: GroupExecution,
		Short:   "[Agent-Safe: Opaque] Execute a command with secrets via FD-3 memory slice (zero env vars)",
		Long: `Execute a command with secrets injected via an anonymous inherited file descriptor (FD 3)
residing exclusively in memory, leaving zero plaintext footprint in process environment tables.`,
		Args: cobra.MinimumNArgs(1),
		PreRun: func(cmd *cobra.Command, args []string) {
			if app.Locksmith != nil && app.Locksmith.Options.AuditIdentity == "" {
				app.Locksmith.Options.AuditIdentity = "cli:slice"
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			dashIdx := cmd.ArgsLenAtDash()
			var effectiveSliceKey string
			var commandArgs []string

			if dashIdx > 0 {
				effectiveSliceKey = args[0]
				commandArgs = args[dashIdx:]
			} else if dashIdx == 0 {
				effectiveSliceKey = ""
				commandArgs = args
			} else {
				if len(args) > 1 {
					effectiveSliceKey = args[0]
					commandArgs = args[1:]
				} else {
					effectiveSliceKey = ""
					commandArgs = args
				}
			}

			if len(commandArgs) == 0 {
				return cmd.Help()
			}

			exitCode, err := app.Locksmith.RunSlice(commandArgs, effectiveSliceKey, envFile)
			if err != nil {
				return err
			}

			exit := app.ExitFunc
			if exit == nil {
				exit = os.Exit
			}
			exit(exitCode)
			return nil
		},
	}
	cmd.Flags().StringVarP(&envFile, "env-file", "f", "", "Path to an environment file")
	return cmd
}
