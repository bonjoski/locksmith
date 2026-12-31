package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func seedEnvSecret(mc *mockCache, key, value string) {
	mc.secrets[key] = locksmith.Secret{
		Value:     []byte(value),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(24 * time.Hour),
	}
}

func TestEnvCmd_NoConfig(t *testing.T) {
	env := newTestEnv()
	if err := env.exec("env", "--no-cache"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if env.out.Len() != 0 {
		t.Errorf("expected no output when shell.env is empty, got: %q", env.out.String())
	}
}

func TestEnvCmd_ExportsSecrets(t *testing.T) {
	env := newTestEnv()

	mc := env.app.Locksmith.Cache.(*mockCache)
	seedEnvSecret(mc, "api/key", "supersecret")
	seedEnvSecret(mc, "db/password", "hunter2")

	env.app.Config.Shell = locksmith.ShellConfig{
		Env: map[string]string{
			"MY_API_KEY":  "locksmith://api/key",
			"DB_PASSWORD": "locksmith://db/password",
		},
	}

	if err := env.exec("env", "--no-cache", "--shell", "sh"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := env.out.String()
	if !strings.Contains(out, "export MY_API_KEY='supersecret'") {
		t.Errorf("expected MY_API_KEY export, got: %q", out)
	}
	if !strings.Contains(out, "export DB_PASSWORD='hunter2'") {
		t.Errorf("expected DB_PASSWORD export, got: %q", out)
	}
}

func TestEnvCmd_FishOutput(t *testing.T) {
	env := newTestEnv()

	mc := env.app.Locksmith.Cache.(*mockCache)
	seedEnvSecret(mc, "api/key", "supersecret")

	env.app.Config.Shell = locksmith.ShellConfig{
		Env: map[string]string{
			"MY_API_KEY": "locksmith://api/key",
		},
	}

	if err := env.exec("env", "--no-cache", "--shell", "fish"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := env.out.String()
	if !strings.Contains(out, "set -gx MY_API_KEY") {
		t.Errorf("expected fish set -gx output, got: %q", out)
	}
}

func TestEnvCmd_QuotesSpecialChars(t *testing.T) {
	env := newTestEnv()

	mc := env.app.Locksmith.Cache.(*mockCache)
	seedEnvSecret(mc, "tricky/secret", "it's a secret")

	env.app.Config.Shell = locksmith.ShellConfig{
		Env: map[string]string{
			"TRICKY": "locksmith://tricky/secret",
		},
	}

	if err := env.exec("env", "--no-cache", "--shell", "sh"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	out := env.out.String()
	if !strings.Contains(out, `export TRICKY='it'\''s a secret'`) {
		t.Errorf("expected single-quote escaped value, got: %q", out)
	}
}
