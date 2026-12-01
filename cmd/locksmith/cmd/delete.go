package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var deleteCmd = &cobra.Command{
	Use:     "delete <key>",
	Aliases: []string{"rm"},
	GroupID: GroupCoreSecrets,
	Short:   "[Human-Interactive] Remove a secret from the biometric vault (alias: rm)",
	Args:    cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		key := args[0]
		if err := ls.Delete(key); err != nil {
			return fmt.Errorf("error deleting secret: %w", err)
		}

		if !globalQuiet {
			fmt.Fprintf(cmd.OutOrStdout(), "Successfully deleted secret '%s'\n", key)
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(deleteCmd)
}
