package cmd

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/spf13/cobra"
)

func newCredentialCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "credential <get|store|erase>",
		GroupID: GroupPlugins,
		Short:   "[Plugin: Raw-Stdout] Git credential helper capability",
		Long:    "Acts as a Git credential helper by reading key=value pairs from stdin and returning matching credentials on stdout.",
		Args:    cobra.ExactArgs(1),
		PreRun: func(cmd *cobra.Command, args []string) {
			if app.Locksmith != nil && app.Locksmith.Options.AuditIdentity == "" {
				app.Locksmith.Options.AuditIdentity = "git-credential"
			}
			// No special OnlyCached mode needed - cache expiry will trigger biometric refresh
			// which is acceptable UX (once per hour). This prevents the bug where expired cache
			// caused git to prompt for password re-entry when credential was already in keychain.
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			action := strings.ToLower(args[0])

			inputs, err := readGitCredentialInput(cmd.InOrStdin())
			if err != nil {
				return fmt.Errorf("error reading git credential input: %w", err)
			}

			switch action {
			case "get":
				return handleGet(app, cmd, inputs)
			case "store":
				return handleStore(app, cmd, inputs)
			case "erase":
				return handleErase(app, cmd, inputs)
			default:
				return fmt.Errorf("unsupported action '%s'. Supported actions: get, store, erase", action)
			}
		},
	}
}

func validateCredentialComponent(field, val string, allowEmpty bool) error {
	if val == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("invalid git credential %s: value is required", field)
	}
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("invalid git credential %s: value cannot be blank", field)
	}
	if strings.ContainsAny(val, "/\\\x00\r\n") || strings.Contains(val, "..") {
		return fmt.Errorf("invalid git credential %s: contains forbidden path or control characters", field)
	}
	return nil
}

func validateCredentialOutputLine(field, val string) error {
	if strings.ContainsAny(val, "\x00\r\n") {
		return fmt.Errorf("refusing to emit git credential %s containing control characters", field)
	}
	return nil
}

func validateGitCredentialInputs(inputs map[string]string) error {
	if err := validateCredentialComponent("protocol", inputs["protocol"], true); err != nil {
		return err
	}
	if err := validateCredentialComponent("host", inputs["host"], false); err != nil {
		return err
	}
	if err := validateCredentialComponent("username", inputs["username"], true); err != nil {
		return err
	}
	return nil
}

func readGitCredentialInput(r io.Reader) (map[string]string, error) {
	scanner := bufio.NewScanner(r)
	inputs := make(map[string]string)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		if strings.ContainsAny(line, "\x00\r\n") {
			return nil, fmt.Errorf("invalid git credential line containing control characters")
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			inputs[parts[0]] = parts[1]
		}
	}
	return inputs, scanner.Err()
}

func findGitUserSecret(ls *locksmith.Locksmith, host, username string) (*locksmith.Secret, string) {
	if username != "" {
		key := fmt.Sprintf("git/%s/%s", host, username)
		secret, err := ls.GetWithMetadata(key)
		if err == nil && secret != nil && len(secret.Value) > 0 {
			return secret, key
		}
	}
	return nil, ""
}

func findGitGenericSecret(ls *locksmith.Locksmith, host string) (*locksmith.Secret, string) {
	key := fmt.Sprintf("git/%s", host)
	secret, err := ls.GetWithMetadata(key)
	if err == nil && secret != nil && len(secret.Value) > 0 {
		return secret, key
	}
	return nil, ""
}

func findGitIntegrationSecret(ls *locksmith.Locksmith, host string) (*locksmith.Secret, string) {
	switch host {
	case "github.com":
		key := "github/gh/token"
		secret, err := ls.GetWithMetadata(key)
		if err == nil && secret != nil && len(secret.Value) > 0 {
			return secret, key
		}
	case "gitlab.com":
		key := "gitlab/glab/token"
		secret, err := ls.GetWithMetadata(key)
		if err == nil && secret != nil && len(secret.Value) > 0 {
			return secret, key
		}
	}
	return nil, ""
}

func findGitSingleUserSecret(ls *locksmith.Locksmith, host string) (*locksmith.Secret, string, string) {
	keys, err := ls.ListKeyNames()
	if err != nil {
		return nil, "", ""
	}
	prefix := fmt.Sprintf("git/%s/", host)
	var matchingKeys []string
	for _, k := range keys {
		if strings.HasPrefix(k, prefix) {
			matchingKeys = append(matchingKeys, k)
		}
	}
	if len(matchingKeys) == 1 {
		key := matchingKeys[0]
		secret, err := ls.GetWithMetadata(key)
		if err == nil && secret != nil && len(secret.Value) > 0 {
			return secret, key, strings.TrimPrefix(key, prefix)
		}
	}
	return nil, "", ""
}

func handleGet(app *App, cmd *cobra.Command, inputs map[string]string) error {
	if err := validateGitCredentialInputs(inputs); err != nil {
		return err
	}
	host := inputs["host"]
	username := inputs["username"]

	var matchedSecret *locksmith.Secret
	var matchedKey string

	// 1. Try git/<host>/<username> if username is provided
	matchedSecret, matchedKey = findGitUserSecret(app.Locksmith, host, username)

	// 2. Try git/<host>
	if matchedSecret == nil {
		matchedSecret, matchedKey = findGitGenericSecret(app.Locksmith, host)
	}

	// 3. Fallbacks
	if matchedSecret == nil {
		matchedSecret, matchedKey = findGitIntegrationSecret(app.Locksmith, host)
	}

	// 4. Try matching multiple git/<host>/<some_username> keys if username is empty
	if matchedSecret == nil && username == "" {
		var matchedUser string
		matchedSecret, matchedKey, matchedUser = findGitSingleUserSecret(app.Locksmith, host)
		if matchedSecret != nil {
			username = matchedUser
		}
	}

	if matchedSecret == nil {
		return nil
	}

	// Determine username to output
	outUsername := username
	if outUsername == "" {
		if matchedSecret.Metadata != nil && matchedSecret.Metadata["username"] != "" {
			outUsername = matchedSecret.Metadata["username"]
		} else if matchedKey == "github/gh/token" || matchedKey == "gitlab/glab/token" {
			outUsername = "oauth2"
		} else {
			outUsername = "git"
		}
	}

	if err := validateCredentialOutputLine("username", outUsername); err != nil {
		return err
	}
	if err := validateCredentialOutputLine("password", string(matchedSecret.Value)); err != nil {
		return err
	}

	// Output to stdout
	fmt.Fprintf(cmd.OutOrStdout(), "username=%s\n", outUsername)
	fmt.Fprintf(cmd.OutOrStdout(), "password=%s\n", string(matchedSecret.Value))
	return nil
}

func handleStore(app *App, _ *cobra.Command, inputs map[string]string) error {
	if err := validateGitCredentialInputs(inputs); err != nil {
		return err
	}
	protocol := inputs["protocol"]
	host := inputs["host"]
	username := inputs["username"]
	password := inputs["password"]

	if err := validateCredentialOutputLine("password", password); err != nil {
		return err
	}
	if password == "" {
		return nil
	}

	var key string
	if username != "" {
		key = fmt.Sprintf("git/%s/%s", host, username)
	} else {
		key = fmt.Sprintf("git/%s", host)
	}

	// Check if credential already exists
	existing, err := app.Locksmith.GetWithMetadata(key)
	if err != nil {
		return fmt.Errorf("failed to retrieve credential for '%s': %w (if not yet stored, run: locksmith add %s <username> --git)", host, err, host)
	}
	if existing == nil {
		// Credential does not exist in locksmith - error instead of storing
		// This enforces explicit credential management via 'locksmith add --git'
		return fmt.Errorf("credential for '%s' not found in locksmith. Please add it explicitly:\n  locksmith add %s <username> --git", host, host)
	}

	if string(existing.Value) == password {
		// Credential unchanged - just refresh cache without keychain write
		secret := locksmith.Secret{
			Value:            []byte(password),
			CreatedAt:        existing.CreatedAt,
			ExpiresAt:        existing.ExpiresAt,
			SecretType:       locksmith.SecretTypePassword,
			OwnerApplication: "git",
			SourceURL:        fmt.Sprintf("%s://%s", protocol, host),
			Metadata: map[string]string{
				"protocol": protocol,
				"host":     host,
			},
		}
		if username != "" {
			secret.Metadata["username"] = username
		}
		if inputs["path"] != "" {
			secret.Metadata["path"] = inputs["path"]
		}
		return app.Locksmith.Cache.Set(key, secret, locksmith.DefaultCacheTTL)
	}

	// Credential exists but value changed - update it
	metadata := map[string]string{
		"protocol": protocol,
		"host":     host,
	}
	if username != "" {
		metadata["username"] = username
	}
	if inputs["path"] != "" {
		metadata["path"] = inputs["path"]
	}

	err = app.Locksmith.SetWithContext(
		key,
		[]byte(password),
		existing.ExpiresAt, // preserve existing expiration
		app.BiometricReqs,
		locksmith.SecretTypePassword,
		"git",
		fmt.Sprintf("%s://%s", protocol, host),
		metadata,
	)
	if err != nil {
		return fmt.Errorf("failed to update credential: %w", err)
	}

	return nil
}

func handleErase(app *App, _ *cobra.Command, inputs map[string]string) error {
	if err := validateGitCredentialInputs(inputs); err != nil {
		return err
	}
	host := inputs["host"]
	username := inputs["username"]

	keysToDelete := []string{}
	if username != "" {
		key := fmt.Sprintf("git/%s/%s", host, username)
		keysToDelete = append(keysToDelete, key)
	} else {
		keysToDelete = append(keysToDelete, fmt.Sprintf("git/%s", host))
		keys, err := app.Locksmith.List()
		if err == nil {
			prefix := fmt.Sprintf("git/%s/", host)
			for k := range keys {
				if strings.HasPrefix(k, prefix) {
					keysToDelete = append(keysToDelete, k)
				}
			}
		}
	}

	for _, k := range keysToDelete {
		// Check if it exists first
		secret, err := app.Locksmith.GetWithMetadata(k)
		if err == nil && secret != nil {
			if err := app.Locksmith.Delete(k); err != nil {
				fmt.Fprintf(os.Stderr, "warning: failed to delete key %s: %v\n", k, err)
			}
		}
	}

	return nil
}
