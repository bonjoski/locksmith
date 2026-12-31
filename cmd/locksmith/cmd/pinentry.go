package cmd

import (
	"github.com/bonjoski/locksmith/v2/pkg/agent"
	"github.com/spf13/cobra"
)

func newPinentryCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:    "pinentry",
		Short:  "Internal GPG pinentry helper",
		Hidden: true,
		PreRun: func(cmd *cobra.Command, args []string) {
			if app.Locksmith != nil && app.Locksmith.Options.AuditIdentity == "" {
				app.Locksmith.Options.AuditIdentity = "gpg:pinentry"
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Locksmith != nil && app.Locksmith.Options.AuditIdentity == "" {
				app.Locksmith.Options.AuditIdentity = "gpg:pinentry"
			}
			return agent.RunPinentry(app.Locksmith)
		},
	}
}
