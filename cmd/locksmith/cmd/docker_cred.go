package cmd

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"github.com/spf13/cobra"
)

// DockerCredential implements the Docker credsStore JSON payload schema.
type DockerCredential struct {
	ServerURL string `json:"ServerURL"`
	Username  string `json:"Username"`
	Secret    string `json:"Secret"`
}

const (
	dockerServersIndexKey = "docker/_servers"
	maxDockerCredInput    = 64 * 1024
)

func newDockerCredCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:     "docker-cred <get|store|erase|list>",
		GroupID: GroupPlugins,
		Short:   "[Plugin: Raw-Stdout] Docker credential helper eliminating plaintext ~/.docker/config.json auths",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if app.Locksmith == nil {
				return errors.New("locksmith vault is not initialized")
			}
			action := strings.ToLower(strings.TrimSpace(args[0]))
			switch action {
			case "store":
				return handleDockerCredStore(app, cmd.InOrStdin())
			case "get":
				return handleDockerCredGet(app, cmd.InOrStdin(), cmd.OutOrStdout())
			case "erase":
				return handleDockerCredErase(app, cmd.InOrStdin())
			case "list":
				return handleDockerCredList(app, cmd.OutOrStdout())
			case "version":
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), app.Version)
				return nil
			default:
				return fmt.Errorf("unsupported docker-cred action %q (expected: get, store, erase, list)", args[0])
			}
		},
	}
}

func normalizeDockerServerURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", errors.New("docker-cred: ServerURL must not be empty")
	}
	if strings.ContainsAny(u, "\x00\r\n") {
		return "", errors.New("docker-cred: illegal control character in ServerURL")
	}
	return u, nil
}

func dockerSecretKeyForServer(serverURL string) string {
	sum := sha512.Sum512([]byte(serverURL))
	return "docker/reg/" + hex.EncodeToString(sum[:16])
}

// legacyDockerSecretKeyForServer derives the pre-v3.6.0 SHA-256 keychain lookup key
// for transparent upgrade migration and erase cleanup without orphaning old entries.
func legacyDockerSecretKeyForServer(serverURL string) string {
	sum := sha256.Sum256([]byte(serverURL))
	return "docker/reg/" + hex.EncodeToString(sum[:16])
}

func loadDockerServerIndex(app *App) map[string]string {
	idx := make(map[string]string)
	opts := app.Locksmith.Options
	opts.AuditIdentity = "docker:credsStore:list"
	if data, err := app.Locksmith.GetWithOptions(dockerServersIndexKey, opts); err == nil && len(data) > 0 {
		if uErr := json.Unmarshal(data, &idx); uErr != nil {
			idx = make(map[string]string)
		}
	}
	return idx
}

func saveDockerServerIndex(app *App, idx map[string]string) error {
	raw, err := json.Marshal(idx)
	if err != nil {
		return err
	}
	forever := time.Now().Add(365 * 24 * time.Hour * 10)
	return app.Locksmith.SetWithBiometrics(dockerServersIndexKey, raw, forever, false)
}

func handleDockerCredStore(app *App, r io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(r, maxDockerCredInput))
	if err != nil {
		return fmt.Errorf("docker-cred store: failed to read stdin: %w", err)
	}
	defer slice.ExplicitBzero(raw)

	var cred DockerCredential
	if err := json.Unmarshal(raw, &cred); err != nil {
		return fmt.Errorf("docker-cred store: invalid JSON payload: %w", err)
	}
	serverURL, err := normalizeDockerServerURL(cred.ServerURL)
	if err != nil {
		return err
	}
	cred.ServerURL = serverURL

	payload, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	defer slice.ExplicitBzero(payload)

	forever := time.Now().Add(365 * 24 * time.Hour * 10)
	primaryKey := dockerSecretKeyForServer(serverURL)
	if err := app.Locksmith.SetWithBiometrics(primaryKey, payload, forever, app.BiometricReqs); err != nil {
		return fmt.Errorf("docker-cred store: failed to persist credential: %w", err)
	}
	if legacyKey := legacyDockerSecretKeyForServer(serverURL); legacyKey != primaryKey {
		if delErr := app.Locksmith.Delete(legacyKey); delErr != nil {
			// Best-effort cleanup of legacy key after storing canonical key.
			_ = delErr
		}
	}

	idx := loadDockerServerIndex(app)
	idx[serverURL] = cred.Username
	return saveDockerServerIndex(app, idx)
}

func handleDockerCredGet(app *App, r io.Reader, w io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(r, maxDockerCredInput))
	if err != nil {
		return fmt.Errorf("docker-cred get: failed to read stdin: %w", err)
	}
	serverURL, err := normalizeDockerServerURL(string(raw))
	if err != nil {
		return err
	}

	opts := app.Locksmith.Options
	if opts.AuditIdentity == "" {
		opts.AuditIdentity = "docker:credsStore:get"
	}
	primaryKey := dockerSecretKeyForServer(serverURL)
	data, err := app.Locksmith.GetWithOptions(primaryKey, opts)
	if err != nil || len(data) == 0 {
		legacyKey := legacyDockerSecretKeyForServer(serverURL)
		if legacyKey != primaryKey {
			if legacyData, legacyErr := app.Locksmith.GetWithOptions(legacyKey, opts); legacyErr == nil && len(legacyData) > 0 {
				data = legacyData
				migCopy := append([]byte(nil), legacyData...)
				defer slice.ExplicitBzero(migCopy)
				forever := time.Now().Add(365 * 24 * time.Hour * 10)
				if migErr := app.Locksmith.SetWithBiometrics(primaryKey, migCopy, forever, app.BiometricReqs); migErr == nil {
					if delErr := app.Locksmith.Delete(legacyKey); delErr != nil {
						// Best-effort cleanup of legacy key after migrating to canonical key.
						_ = delErr
					}
				}
			}
		}
	}
	if len(data) == 0 {
		return fmt.Errorf("credentials not found in native keychain for %s", serverURL)
	}
	defer slice.ExplicitBzero(data)

	var cred DockerCredential
	if err := json.Unmarshal(data, &cred); err != nil {
		return fmt.Errorf("docker-cred get: corrupt vault entry: %w", err)
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(cred)
}

func handleDockerCredErase(app *App, r io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(r, maxDockerCredInput))
	if err != nil {
		return fmt.Errorf("docker-cred erase: failed to read stdin: %w", err)
	}
	serverURL, err := normalizeDockerServerURL(string(raw))
	if err != nil {
		return err
	}

	primaryKey := dockerSecretKeyForServer(serverURL)
	if delErr := app.Locksmith.Delete(primaryKey); delErr != nil {
		// Best-effort delete: proceed to prune legacy key and index even if primary was already absent.
		_ = delErr
	}
	if legacyKey := legacyDockerSecretKeyForServer(serverURL); legacyKey != primaryKey {
		if delErr := app.Locksmith.Delete(legacyKey); delErr != nil {
			// Best-effort cleanup of legacy key during erase.
			_ = delErr
		}
	}
	idx := loadDockerServerIndex(app)
	if _, exists := idx[serverURL]; exists {
		delete(idx, serverURL)
		return saveDockerServerIndex(app, idx)
	}
	return nil
}

func handleDockerCredList(app *App, w io.Writer) error {
	idx := loadDockerServerIndex(app)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(idx)
}
