package cmd

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

func newExistsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "exists <key>",
		GroupID: GroupCoreSecrets,
		Short:   "[Agent-Safe: Opaque] Check whether a secret key exists without revealing its value",
		Long:    "Check if a secret key exists in the active Locksmith vault (exit 0 when present, 1 when missing). Never prints or serializes secret values.",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			key := strings.TrimSpace(args[0])
			if key == "" || key != args[0] {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_INVALID_KEY",
					Summary:        fmt.Sprintf("Invalid secret key %q", args[0]),
					RemediationCmd: "locksmith list",
					WhyOneLiner:    "Provide a non-empty exact secret key name without leading or trailing whitespace.",
					ExitCode:       2,
				}
			}

			keys, err := app.Locksmith.ListKeyNames()
			if err != nil {
				return fmt.Errorf("error checking key existence: %w", err)
			}

			found := false
			for _, k := range keys {
				if k == key {
					found = true
					break
				}
			}

			if app.JSONOutput {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(struct {
					Key    string `json:"key"`
					Exists bool   `json:"exists"`
				}{Key: key, Exists: found}); err != nil {
					return err
				}
			} else if !app.Quiet {
				if found {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "EXISTS: %s\n", key)
				} else {
					_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "MISSING: %s\n", key)
				}
			}

			if !found {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "LOCKSMITH_SECRET_NOT_FOUND",
					Summary:        fmt.Sprintf("Secret key %q was not found in the vault", key),
					RemediationCmd: fmt.Sprintf("locksmith add %s <value>", key),
					WhyOneLiner:    "Run `locksmith list` to inspect stored key names or `locksmith add` to store a new key.",
					ExitCode:       1,
					Rendered:       app.JSONOutput || !app.Quiet,
				}
			}
			return nil
		},
	}
}
