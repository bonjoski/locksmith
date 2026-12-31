package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func TestRunCommandArgs(t *testing.T) {
	env := newTestEnv()
	if err := env.exec("run"); err == nil {
		t.Error("Expected error when running without command arguments, got nil")
	}
}

func TestRunCommandSuccess(t *testing.T) {
	env := newTestEnv()

	var capturedExitCode int
	env.app.ExitFunc = func(code int) {
		capturedExitCode = code
	}

	mc := env.app.Locksmith.Cache.(*mockCache)
	mc.secrets["test/key"] = locksmith.Secret{
		Value:     []byte("my-secret-val"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}

	mb := &mockRunBackend{
		secrets: make(map[string][]byte),
	}
	sec := locksmith.Secret{
		Value:     []byte("my-secret-val"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}
	secData, _ := json.Marshal(sec)
	mb.secrets["test/key"] = secData
	env.app.Locksmith.Backend = mb

	os.Setenv("TEST_RUN_VAR", "locksmith://test/key")
	defer os.Unsetenv("TEST_RUN_VAR")

	tmpDir, err := os.MkdirTemp("", "locksmith-run-test-*")
	if err != nil {
		t.Fatalf("Failed to create tmp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	envPath := filepath.Join(tmpDir, ".env")
	err = os.WriteFile(envPath, []byte("LOCKSMITH_SECRET_TEST_FILE_VAR=test/key"), 0644)
	if err != nil {
		t.Fatalf("Failed to write env file: %v", err)
	}

	if err := env.exec("run", "--env-file", envPath, "--", "true"); err != nil {
		t.Fatalf("run command execution failed: %v", err)
	}

	if capturedExitCode != 0 {
		t.Errorf("Expected exit code 0, got %d", capturedExitCode)
	}
}

type mockRunBackend struct {
	secrets map[string][]byte
}

func (m *mockRunBackend) Set(service, account string, data []byte, requireBiometrics bool) error {
	return nil
}

func (m *mockRunBackend) Get(service, account string, useBiometrics bool, prompt string) ([]byte, error) {
	return m.secrets[account], nil
}

func (m *mockRunBackend) Delete(service, account string, useBiometrics bool, prompt string) error {
	return nil
}

func (m *mockRunBackend) List(service string, useBiometrics bool, prompt string) ([]string, error) {
	return []string{}, nil
}
