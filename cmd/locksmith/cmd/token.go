package cmd

import (
	"github.com/spf13/cobra"
)

var tokenCmd = &cobra.Command{
	Use:     "token",
	GroupID: GroupIdentity,
	Hidden:  true,
	Short:   "[Human-Interactive] Token management commands (deprecated alias for get)",
}

var tokenGetCmd = &cobra.Command{
	Use:   "get <key>",
	Short: "Retrieve a secret (alias for get)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// Just call the main get command's RunE
		return getCmd.RunE(cmd, args)
	},
}

func init() {
	rootCmd.AddCommand(tokenCmd)
	tokenCmd.AddCommand(tokenGetCmd)

	// Inherit global --json; keep local -n/--no-newline alias for token get
	tokenGetCmd.Flags().BoolVarP(&noNewline, "no-newline", "n", false, "Do not print a trailing newline")
}
