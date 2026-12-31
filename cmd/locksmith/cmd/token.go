package cmd

import (
	"github.com/spf13/cobra"
)

func newTokenCmd(app *App) *cobra.Command {
	tokenCmd := &cobra.Command{
		Use:     "token",
		GroupID: GroupIdentity,
		Hidden:  true,
		Short:   "[Human-Interactive] Token management commands (deprecated alias for get)",
	}

	var noNewline bool
	tokenGetCmd := &cobra.Command{
		Use:   "get <key>",
		Short: "Retrieve a secret (alias for get)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runGetCmd(app, noNewline, cmd, args)
		},
	}
	// Inherit global --json; keep local -n/--no-newline alias for token get
	tokenGetCmd.Flags().BoolVarP(&noNewline, "no-newline", "n", false, "Do not print a trailing newline")

	tokenCmd.AddCommand(tokenGetCmd)
	return tokenCmd
}
