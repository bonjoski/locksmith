package cmd

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func integrationRequiredVaultSecret(name string, field string, locksmithPath string) (requiredKey string, importHint string, ok bool) {
	intName := strings.TrimSpace(strings.ToLower(name))
	f := strings.TrimSpace(strings.ToLower(field))

	if intName == "gh" {
		requiredKey = "github/gh/token"
		importHint = fmt.Sprintf("command gh auth token | %q add %s --type token --owner-app github --source-url https://github.com", locksmithPath, requiredKey)
		return requiredKey, importHint, true
	}

	if intName == "glab" {
		switch f {
		case "oauth2_refresh_token", "refresh_token":
			requiredKey = "gitlab/glab/oauth2_refresh_token"
			importHint = fmt.Sprintf("manual step: add token to Locksmith first with %q add %s --type oauth_token --owner-app gitlab --source-url https://gitlab.com", locksmithPath, requiredKey)
			return requiredKey, importHint, true
		case "job_token":
			requiredKey = "gitlab/glab/job_token"
			importHint = fmt.Sprintf("manual step: add token to Locksmith first with %q add %s --type token --owner-app gitlab --source-url https://gitlab.com", locksmithPath, requiredKey)
			return requiredKey, importHint, true
		default:
			requiredKey = "gitlab/glab/token"
			importHint = fmt.Sprintf("command glab auth token | %q add %s --type oauth_token --owner-app gitlab --source-url https://gitlab.com", locksmithPath, requiredKey)
			return requiredKey, importHint, true
		}
	}

	if intName == "acli" {
		switch f {
		case "refresh_token":
			requiredKey = "atlassian/acli/oauth2_refresh_token"
			importHint = fmt.Sprintf("manual step: add token to Locksmith first with %q add %s --type oauth_token --owner-app atlassian --source-url https://api.atlassian.com", locksmithPath, requiredKey)
			return requiredKey, importHint, true
		case "id_token":
			requiredKey = "atlassian/acli/id_token"
			importHint = fmt.Sprintf("manual step: add token to Locksmith first with %q add %s --type oauth_token --owner-app atlassian --source-url https://api.atlassian.com", locksmithPath, requiredKey)
			return requiredKey, importHint, true
		case "client_secret", "secret", "password", "private_key", "privatekey", "credential", "credentials":
			requiredKey = "atlassian/acli/secret"
			importHint = fmt.Sprintf("manual step: add secret to Locksmith first with %q add %s --type token --owner-app atlassian --source-url https://api.atlassian.com", locksmithPath, requiredKey)
			return requiredKey, importHint, true
		default:
			requiredKey = "atlassian/acli/token"
			importHint = fmt.Sprintf("manual step: add token to Locksmith first with %q add %s --type oauth_token --owner-app atlassian --source-url https://api.atlassian.com", locksmithPath, requiredKey)
			return requiredKey, importHint, true
		}
	}

	return "", "", false
}

func integrationFindingField(keyPath string) string {
	v := strings.TrimSpace(strings.ToLower(keyPath))
	if v == "" {
		return "token"
	}

	open := strings.LastIndex(v, "(")
	closeIdx := strings.LastIndex(v, ")")
	if open >= 0 && closeIdx > open {
		inside := strings.TrimSpace(v[open+1 : closeIdx])
		if inside != "" {
			return inside
		}
	}

	parts := strings.Split(v, ".")
	last := strings.TrimSpace(parts[len(parts)-1])
	last = strings.TrimPrefix(last, "[")
	last = strings.TrimSuffix(last, "]")
	if last == "" {
		return "token"
	}
	return last
}

func normalizedAliasShell(raw string) string {
	v := strings.TrimSpace(strings.ToLower(raw))
	if v == "" || v == "auto" {
		if runtime.GOOS == "windows" {
			return "powershell"
		}
		return "bash"
	}
	supported := map[string]struct{}{
		"bash":       {},
		"zsh":        {},
		"fish":       {},
		"powershell": {},
		"cmd":        {},
	}
	if _, ok := supported[v]; ok {
		return v
	}
	if runtime.GOOS == "windows" {
		return "powershell"
	}
	return "bash"
}

func integrationExecAliasCommand(name string, shellName string) (string, bool) {
	intName := strings.TrimSpace(strings.ToLower(name))
	if intName == "" {
		return "", false
	}
	if intName != "acli" && intName != "gh" && intName != "glab" {
		return "", false
	}

	shell := normalizedAliasShell(shellName)
	target := fmt.Sprintf("locksmith exec %s --", intName)

	switch shell {
	case "fish":
		return fmt.Sprintf("abbr -a %s '%s'", intName, target), true
	case "powershell":
		return fmt.Sprintf("function global:%s { locksmith exec %s -- $args }", intName, intName), true
	case "cmd":
		return fmt.Sprintf("doskey %s=locksmith exec %s -- $*", intName, intName), true
	default: // bash, zsh
		return fmt.Sprintf("alias %s='%s'", intName, target), true
	}
}

func integrationMigrateTargets(target string) ([]string, error) {
	normalized := strings.TrimSpace(strings.ToLower(target))
	supported := []string{"acli", "gh", "glab"}
	if normalized == "" || normalized == "all" {
		return supported, nil
	}
	for _, s := range supported {
		if normalized == s {
			return []string{normalized}, nil
		}
	}
	return nil, fmt.Errorf("unsupported integration '%s' for migrate (supported: acli, gh, glab, all)", normalized)
}

func migrateIntegrationSecrets(ls *locksmith.Locksmith, name string) (stored []string, missing []string, err error) {
	switch strings.TrimSpace(strings.ToLower(name)) {
	case "gh":
		return migrateGHSecrets(ls)
	case "glab":
		return migrateGLABSecrets(ls)
	case "acli":
		return migrateACLISecrets(ls)
	default:
		return nil, nil, fmt.Errorf("unsupported integration '%s' for migrate", name)
	}
}

func migrateGHSecrets(ls *locksmith.Locksmith) (stored []string, missing []string, err error) {
	tok, cmdErr := ghAuthTokenOutput(context.Background())
	if cmdErr != nil || tok == "" {
		return nil, []string{"github/gh/token"}, nil
	}
	if err := storeMigratedSecret(ls, "github/gh/token", tok, "token", "github", "https://github.com"); err != nil {
		return nil, nil, err
	}
	return []string{"github/gh/token"}, nil, nil
}

func migrateGLABSecrets(ls *locksmith.Locksmith) (stored []string, missing []string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to resolve user home directory: %w", err)
	}

	paths := []string{
		filepath.Join(home, "Library", "Application Support", "glab-cli", "config.yml"),
		filepath.Join(home, ".config", "glab-cli", "config.yml"),
		filepath.Join(home, ".config", "glab-cli", "hosts.yml"),
	}

	tok, _ := firstScalarFromFiles(paths, "token")
	if tok != "" {
		if err := storeMigratedSecret(ls, "gitlab/glab/token", tok, "oauth_token", "gitlab", "https://gitlab.com"); err != nil {
			return nil, nil, err
		}
		stored = append(stored, "gitlab/glab/token")
	} else {
		missing = append(missing, "gitlab/glab/token")
	}

	refresh, _ := firstScalarFromFiles(paths, "oauth2_refresh_token")
	if refresh != "" {
		if err := storeMigratedSecret(ls, "gitlab/glab/oauth2_refresh_token", refresh, "oauth_token", "gitlab", "https://gitlab.com"); err != nil {
			return nil, nil, err
		}
		stored = append(stored, "gitlab/glab/oauth2_refresh_token")
	} else {
		missing = append(missing, "gitlab/glab/oauth2_refresh_token")
	}

	jobToken, _ := firstScalarFromFiles(paths, "job_token")
	if jobToken != "" {
		if err := storeMigratedSecret(ls, "gitlab/glab/job_token", jobToken, "token", "gitlab", "https://gitlab.com"); err != nil {
			return nil, nil, err
		}
		stored = append(stored, "gitlab/glab/job_token")
	}

	return stored, missing, nil
}

func migrateACLISecrets(ls *locksmith.Locksmith) (stored []string, missing []string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to resolve user home directory: %w", err)
	}

	paths := []string{
		filepath.Join(home, ".config", "acli", "global_auth_config.yaml"),
		filepath.Join(home, ".config", "acli", "jira_config.yaml"),
		filepath.Join(home, ".config", "acli", "confluence_config.yaml"),
	}

	access, _ := firstScalarFromFiles(paths, "access_token")
	if access == "" {
		access, _ = firstScalarFromFiles(paths, "token")
	}
	if access == "" {
		access, _ = firstScalarFromFiles(paths, "oauth_token")
	}
	if access != "" {
		if err := storeMigratedSecret(ls, "atlassian/acli/token", access, "oauth_token", "atlassian", "https://api.atlassian.com"); err != nil {
			return nil, nil, err
		}
		stored = append(stored, "atlassian/acli/token")
	} else {
		missing = append(missing, "atlassian/acli/token")
	}

	refresh, _ := firstScalarFromFiles(paths, "refresh_token")
	if refresh != "" {
		if err := storeMigratedSecret(ls, "atlassian/acli/oauth2_refresh_token", refresh, "oauth_token", "atlassian", "https://api.atlassian.com"); err != nil {
			return nil, nil, err
		}
		stored = append(stored, "atlassian/acli/oauth2_refresh_token")
	}

	idToken, _ := firstScalarFromFiles(paths, "id_token")
	if idToken != "" {
		if err := storeMigratedSecret(ls, "atlassian/acli/id_token", idToken, "oauth_token", "atlassian", "https://api.atlassian.com"); err != nil {
			return nil, nil, err
		}
		stored = append(stored, "atlassian/acli/id_token")
	}

	return stored, missing, nil
}

func storeMigratedSecret(ls *locksmith.Locksmith, key string, value string, secretType string, ownerApp string, sourceURL string) error {
	v := strings.TrimSpace(value)
	if v == "" {
		return nil
	}
	b := []byte(v)
	defer zeroBytesInPlace(b)
	return ls.SetWithContext(
		key,
		b,
		time.Now().Add(integrationMigrateSecretTTL),
		ls.Options.RequireBiometrics,
		locksmith.ParseSecretType(secretType),
		ownerApp,
		sourceURL,
		nil,
	)
}

func ghAuthTokenOutput(ctx context.Context) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, "gh", "auth", "token") // #nosec G204 // fixed command and args
	configureCmdLifecycle(cmd, 3*time.Second)
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return trimScalarValue(string(out)), nil
}

func firstScalarFromFiles(paths []string, wantedKey string) (string, bool) {
	wanted := strings.ToLower(strings.TrimSpace(wantedKey))
	for _, p := range paths {
		v, ok := scalarFromFile(p, wanted)
		if ok {
			return v, true
		}
	}
	return "", false
}

func scalarFromFile(path string, wantedKey string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	s := bufio.NewScanner(f)
	for s.Scan() {
		key, val, ok := parseSimpleKVLine(s.Text())
		if !ok {
			continue
		}
		if key != wantedKey {
			continue
		}
		if val == "" {
			continue
		}
		return val, true
	}

	return "", false
}

func parseSimpleKVLine(line string) (key string, value string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	idx := strings.Index(trimmed, ":")
	if idx <= 0 {
		return "", "", false
	}

	key = strings.ToLower(strings.TrimSpace(trimmed[:idx]))
	value = trimScalarValue(trimmed[idx+1:])
	if key == "" {
		return "", "", false
	}
	return key, value, true
}

func trimScalarValue(raw string) string {
	v := strings.TrimSpace(raw)
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	v = strings.TrimSuffix(v, ",")
	v = strings.TrimSpace(v)
	v = strings.Trim(v, "\"'`")
	v = strings.TrimSpace(v)
	v = strings.TrimRight(v, "\r\n")
	return v
}

func zeroBytesInPlace(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
