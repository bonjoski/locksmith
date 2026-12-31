package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newDeleteCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "delete <key>",
		Aliases: []string{"rm"},
		GroupID: GroupCoreSecrets,
		Short:   "[Human-Interactive] Remove a secret from the biometric vault (alias: rm)",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := args[0]
			if err := app.Locksmith.Delete(key); err != nil {
				return fmt.Errorf("error deleting secret: %w", err)
			}

			if !app.Quiet {
				fmt.Fprintf(cmd.OutOrStdout(), "Successfully deleted secret '%s'\n", key)
			}
			return nil
		},
	}
}
