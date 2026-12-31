package cmd

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith" // #nosec G101
)

// mockCache for CLI tests
type mockCache struct {
	secrets map[string]locksmith.Secret
}

func (m *mockCache) Set(key string, secret locksmith.Secret, ttl time.Duration) error {
	// Copy value to avoid zeroing issues in tests
	val := make([]byte, len(secret.Value))
	copy(val, secret.Value)
	secret.Value = val
	m.secrets[key] = secret
	return nil
}

func (m *mockCache) Get(key string) (*locksmith.Secret, error) {
	s, ok := m.secrets[key]
	if !ok {
		return nil, fmt.Errorf("cache miss")
	}
	return &s, nil
}

func (m *mockCache) Delete(key string) error {
	delete(m.secrets, key)
	return nil
}

func (m *mockCache) IsExpired(key string, ttl time.Duration) bool {
	return false
}

// mockBackend for CLI tests to avoid native keyring dependencies
type mockBackend struct {
	cache    *mockCache
	getCalls int
	setCalls int
	storage  map[string][]byte
}

func (m *mockBackend) Set(service, account string, data []byte, requireBiometrics bool) error {
	m.setCalls++
	if m.storage == nil {
		m.storage = make(map[string][]byte)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.storage[account] = cp
	return nil
}

func (m *mockBackend) Get(service, account string, useBiometrics bool, prompt string) ([]byte, error) {
	m.getCalls++
	if m.storage != nil {
		if raw, ok := m.storage[account]; ok {
			cp := make([]byte, len(raw))
			copy(cp, raw)
			return cp, nil
		}
	}
	return []byte("{\"value\":null,\"created_at\":\"0001-01-01T00:00:00Z\",\"expires_at\":\"0001-01-01T00:00:00Z\"}"), nil
}

func (m *mockBackend) Delete(service, account string, useBiometrics bool, prompt string) error {
	if m.storage != nil {
		delete(m.storage, account)
	}
	return nil
}

func (m *mockBackend) List(service string, useBiometrics bool, prompt string) ([]string, error) {
	if m.cache == nil {
		return []string{}, nil
	}

	keys := make([]string, 0, len(m.cache.secrets))
	for key := range m.cache.secrets {
		keys = append(keys, key)
	}

	return keys, nil
}

func TestRootCommand(t *testing.T) {
	env := newTestEnv()
	if err := env.exec("--version"); err != nil {
		t.Fatalf("Root command execution failed: %v", err)
	}

	if !strings.Contains(env.out.String(), locksmith.Version) {
		t.Errorf("Expected version %s in output, got %s", locksmith.Version, env.out.String())
	}
}

func TestGetCommandFlags(t *testing.T) {
	env := newTestEnv()

	// Test --no-newline flag parsing
	if err := env.exec("get", "nonexistent_test_key_xyz123", "--no-newline"); err != nil {
		t.Errorf("Expected execution to succeed on preset mock key, but it failed: %v", err)
	}
	if strings.HasSuffix(env.out.String(), "\n") {
		t.Errorf("Expected --no-newline output without trailing newline, got %q", env.out.String())
	}

	env.resetCmd()

	// Test --json flag parsing
	_ = env.exec("get", "nonexistent_test_key_xyz123", "--json")
	if !env.app.JSONOutput {
		t.Error("Expected JSONOutput flag to be set to true")
	}
}

func TestTokenSubcommand(t *testing.T) {
	env := newTestEnv()

	// Verify token get aliases to the get command
	if err := env.exec("token", "get", "nonexistent_test_key_xyz123", "-n"); err != nil {
		t.Fatalf("token get -n failed: %v", err)
	}
	if strings.HasSuffix(env.out.String(), "\n") {
		t.Errorf("Expected -n flag to omit trailing newline, got %q", env.out.String())
	}
}

func TestAddCommand(t *testing.T) {
	env := newTestEnv()
	runAddAndAssertSaved(t, env, []string{"add", "test-add-arg", "secret-value"}, "", "test-add-arg", "secret-value", true)

	// 2. Test that 1 argument prompts for missing secret
	env = newTestEnv()
	runAddAndAssertSaved(t, env, []string{"add", "prompt-key"}, "prompt-secret\n\n\n\n", "prompt-key", "prompt-secret", false)
	assertAddPrompts(t, env.out, false)

	// 3. Test that 0 arguments prompts for key and secret
	env = newTestEnv()
	runAddAndAssertSaved(t, env, []string{"add"}, "interactive-key\ninteractive-secret\n\n\n\n", "interactive-key", "interactive-secret", false)
	assertAddPrompts(t, env.out, true)
}

func runAddAndAssertSaved(t *testing.T, env *testEnv, args []string, stdin string, key string, secret string, assertSuccessMsg bool) {
	t.Helper()

	if stdin != "" {
		env.setIn(stdin)
	}
	if err := env.exec(args...); err != nil {
		t.Fatalf("Add command failed: %v", err)
	}

	mc := env.app.Locksmith.Cache.(*mockCache)
	s, ok := mc.secrets[key]
	if !ok {
		t.Fatalf("Expected secret '%s' to be saved", key)
	}
	if string(s.Value) != secret {
		t.Fatalf("Expected secret value '%s', got '%s'", secret, string(s.Value))
	}

	if assertSuccessMsg {
		if !strings.Contains(env.out.String(), "Successfully saved secret") {
			t.Fatalf("Expected success message, got: %s", env.out.String())
		}
	}
}

func assertAddPrompts(t *testing.T, outBuf *bytes.Buffer, expectKeyPrompt bool) {
	t.Helper()

	output := outBuf.String()
	if expectKeyPrompt {
		if !strings.Contains(output, "Key: ") {
			t.Fatalf("Expected prompt output to contain 'Key: ', got: %s", output)
		}
	}
	if !strings.Contains(output, "Secret: ") {
		t.Fatalf("Expected prompt output to contain 'Secret: ', got: %s", output)
	}
	if !strings.Contains(output, "Secret type (optional") {
		t.Fatalf("Expected prompt output to contain optional secret type prompt, got: %s", output)
	}
	if !strings.Contains(output, "Owner app (optional") {
		t.Fatalf("Expected prompt output to contain optional owner app prompt, got: %s", output)
	}
	if !strings.Contains(output, "Source URL (optional)") {
		t.Fatalf("Expected prompt output to contain optional source URL prompt, got: %s", output)
	}
}

func TestListCommand(t *testing.T) {
	env := newTestEnv()
	if err := env.exec("list"); err != nil {
		t.Fatalf("List command failed: %v", err)
	}

	output := env.out.String()
	if !strings.Contains(output, "KEY") {
		t.Fatalf("Expected list output to contain table header, got: %s", output)
	}
	if !strings.Contains(output, "nonexistent_test_key_xyz123") {
		t.Fatalf("Expected list output to contain seeded key, got: %s", output)
	}
}

func TestListCommandDetails(t *testing.T) {
	env := newTestEnv()

	err := env.app.Locksmith.SetWithContext(
		"details-key",
		[]byte("details-secret"),
		time.Now().Add(24*time.Hour),
		false,
		locksmith.SecretTypeOAuthToken,
		"github",
		"https://api.github.com/app/installations/123/access_tokens",
		map[string]string{
			"environment":            "ci",
			"github_app_private_key": "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----",
		},
	)
	if err != nil {
		t.Fatalf("Failed to seed metadata-rich secret: %v", err)
	}

	if err := env.exec("list", "--details"); err != nil {
		t.Fatalf("List --details command failed: %v", err)
	}

	output := env.out.String()
	if !strings.Contains(output, "Key:        details-key") {
		t.Fatalf("Expected details output to contain key, got: %s", output)
	}
	if !strings.Contains(output, "Type:       oauth_token") {
		t.Fatalf("Expected details output to contain secret type, got: %s", output)
	}
	if !strings.Contains(output, "Owner App:  github") {
		t.Fatalf("Expected details output to contain owner application, got: %s", output)
	}
	if !strings.Contains(output, "Source URL: https://api.github.com/app/installations/123/access_tokens") {
		t.Fatalf("Expected details output to contain source URL, got: %s", output)
	}
	if !strings.Contains(output, "Metadata:") || !strings.Contains(output, "  environment: ci") {
		t.Fatalf("Expected details output to contain metadata map, got: %s", output)
	}
	if !strings.Contains(output, "  github_app_private_key: [REDACTED]") {
		t.Fatalf("Expected sensitive metadata to be redacted, got: %s", output)
	}

	mb, ok := env.app.Locksmith.Backend.(*mockBackend)
	if !ok {
		t.Fatalf("Expected mock backend type assertion to succeed")
	}
	if mb.getCalls != 0 {
		t.Fatalf("Expected list --details to avoid per-key backend reads, but Get was called %d times", mb.getCalls)
	}
}

func TestNewRootCmdConcurrentSafe(t *testing.T) {
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			root := NewRootCmd(NewApp("test"))
			if root == nil {
				t.Errorf("NewRootCmd returned nil")
			}
		}()
	}
	wg.Wait()
}
