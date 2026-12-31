package cmd

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/audit"
	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func TestCredentialGet(t *testing.T) {
	env := newTestEnv()

	// Pre-seed some secrets into the mock cache/backend
	mc := env.app.Locksmith.Cache.(*mockCache)
	_ = mc.Set("git/github.com/myuser", locksmith.Secret{
		Value:     []byte("password123"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}, locksmith.DefaultCacheTTL)

	_ = mc.Set("github/gh/token", locksmith.Secret{
		Value:     []byte("ghtokenxyz"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}, locksmith.DefaultCacheTTL)

	// Test 1: get exact match
	env.setIn("protocol=https\nhost=github.com\nusername=myuser\n\n")
	if err := env.exec("credential", "get"); err != nil {
		t.Fatalf("Failed to execute credential get: %v", err)
	}

	outStr := env.out.String()
	if !strings.Contains(outStr, "username=myuser") {
		t.Errorf("Expected username=myuser in output, got %q", outStr)
	}
	if !strings.Contains(outStr, "password=password123") {
		t.Errorf("Expected password=password123 in output, got %q", outStr)
	}

	// Direct lookup check
	directSecret, directErr := env.app.Locksmith.GetWithMetadata("github/gh/token")
	t.Logf("Direct lookup of github/gh/token: secret=%+v, err=%v", directSecret, directErr)
	if directSecret != nil {
		t.Logf("Direct value: %q", string(directSecret.Value))
	}

	// Test 2: fallback to github/gh/token
	env.resetCmd()
	env.setIn("protocol=https\nhost=github.com\n\n")
	if err := env.exec("credential", "get"); err != nil {
		t.Fatalf("Failed to execute credential get: %v", err)
	}

	outStr = env.out.String()
	t.Logf("Fallback test output: %q", outStr)
	// Since no username is in stdin, it falls back to github/gh/token.
	// Since it's github/gh/token, the username outputs as "oauth2".
	if !strings.Contains(outStr, "username=oauth2") {
		t.Errorf("Expected username=oauth2, got %q", outStr)
	}
	if !strings.Contains(outStr, "password=ghtokenxyz") {
		t.Errorf("Expected password=ghtokenxyz, got %q", outStr)
	}
}

func TestCredentialStore(t *testing.T) {
	env := newTestEnv()

	env.setIn("protocol=https\nhost=gitlab.com\nusername=gitlabuser\npassword=tokenabc\n\n")
	if err := env.exec("credential", "store"); err != nil {
		t.Fatalf("Failed to execute credential store: %v", err)
	}

	secret, err := env.app.Locksmith.GetWithMetadata("git/gitlab.com/gitlabuser")
	if err != nil {
		t.Fatalf("Failed to retrieve stored secret: %v", err)
	}
	if secret == nil {
		t.Fatal("Secret was not stored")
		return
	}
	if string(secret.Value) != "tokenabc" {
		t.Errorf("Expected secret value tokenabc, got %q", string(secret.Value))
	}
	if secret.Metadata["username"] != "gitlabuser" {
		t.Errorf("Expected metadata username gitlabuser, got %q", secret.Metadata["username"])
	}
}

func TestCredentialErase(t *testing.T) {
	env := newTestEnv()

	mc := env.app.Locksmith.Cache.(*mockCache)
	_ = mc.Set("git/github.com/myuser", locksmith.Secret{
		Value: []byte("pass"),
	}, locksmith.DefaultCacheTTL)

	env.setIn("protocol=https\nhost=github.com\nusername=myuser\n\n")
	if err := env.exec("credential", "erase"); err != nil {
		t.Fatalf("Failed to execute credential erase: %v", err)
	}

	secret, _ := mc.Get("git/github.com/myuser")
	if secret != nil {
		t.Error("Expected secret to be deleted, but it still exists")
	}
}

func TestAddCommandWithGitFlag(t *testing.T) {
	env := newTestEnv()

	// Test 1: add with host and username (2 args)
	env.setIn("mypassword123\n")
	if err := env.exec("add", "github.com", "mygituser", "--git"); err != nil {
		t.Fatalf("Failed to execute add command with --git flag: %v", err)
	}

	secret, err := env.app.Locksmith.GetWithMetadata("git/github.com/mygituser")
	if err != nil {
		t.Fatalf("Failed to retrieve stored git secret: %v", err)
	}
	if secret == nil {
		t.Fatal("Secret was not stored")
		return
	}
	if string(secret.Value) != "mypassword123" {
		t.Errorf("Expected mypassword123, got %q", string(secret.Value))
	}
	if secret.Metadata["username"] != "mygituser" {
		t.Errorf("Expected mygituser, got %q", secret.Metadata["username"])
	}

	// Test 2: add with host only (1 arg) and username prompted
	env.resetCmd()
	env.setIn("promptuser\npromptpassword\n")
	if err := env.exec("add", "gitlab.com", "--git"); err != nil {
		t.Fatalf("Failed to execute add command with --git flag: %v", err)
	}

	secret, err = env.app.Locksmith.GetWithMetadata("git/gitlab.com/promptuser")
	if err != nil {
		t.Fatalf("Failed to retrieve stored git secret: %v", err)
	}
	if secret == nil {
		t.Fatal("Secret was not stored")
		return
	}
	if string(secret.Value) != "promptpassword" {
		t.Errorf("Expected promptpassword, got %q", string(secret.Value))
	}
	if secret.Metadata["username"] != "promptuser" {
		t.Errorf("Expected promptuser, got %q", secret.Metadata["username"])
	}
}

func TestCredentialCommand_SetsOnlyCached(t *testing.T) {
	env := newTestEnv()

	// Verify OnlyCached starts as false
	if env.app.Locksmith.Options.OnlyCached {
		t.Error("Expected OnlyCached to be false before credential command")
	}

	// Pre-seed cache with a credential
	mc := env.app.Locksmith.Cache.(*mockCache)
	_ = mc.Set("git/github.com/testuser", locksmith.Secret{
		Value:     []byte("cached-token"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}, locksmith.DefaultCacheTTL)

	// Execute credential get command
	env.setIn("protocol=https\nhost=github.com\nusername=testuser\n\n")
	if err := env.exec("credential", "get"); err != nil {
		t.Fatalf("Failed to execute credential get: %v", err)
	}

	// Verify OnlyCached is NOT set (we removed this feature)
	if env.app.Locksmith.Options.OnlyCached {
		t.Error("Expected OnlyCached to remain false (feature removed)")
	}

	// Verify it returned from cache
	outStr := env.out.String()
	if !strings.Contains(outStr, "password=cached-token") {
		t.Errorf("Expected credential to return from cache, got: %q", outStr)
	}
}

func TestCredentialStore_DoesNotSetOnlyCached(t *testing.T) {
	env := newTestEnv()

	// Verify OnlyCached starts as false
	if env.app.Locksmith.Options.OnlyCached {
		t.Error("Expected OnlyCached to be false before credential command")
	}

	env.setIn("protocol=https\nhost=gitlab.com\nusername=storeuser\npassword=storetoken\n\n")
	if err := env.exec("credential", "store"); err != nil {
		t.Fatalf("Failed to execute credential store: %v", err)
	}

	// Verify OnlyCached was NOT set for 'store' action (it should still be false)
	if env.app.Locksmith.Options.OnlyCached {
		t.Error("Expected credential STORE command to NOT set OnlyCached=true")
	}
}

func TestCredentialGet_CacheMiss_ReturnsEmpty(t *testing.T) {
	env := newTestEnv()

	// Execute credential get for a key that doesn't exist in cache or backend
	env.setIn("protocol=https\nhost=gitlab.com\nusername=nonexistent\n\n")

	// Track backend calls
	mb := env.app.Locksmith.Backend.(*mockBackend)
	initialGetCalls := mb.getCalls

	if err := env.exec("credential", "get"); err != nil {
		t.Fatalf("Failed to execute credential get: %v", err)
	}

	// Verify OnlyCached was NOT set (feature removed)
	if env.app.Locksmith.Options.OnlyCached {
		t.Error("Expected OnlyCached to remain false (feature removed)")
	}

	// Verify backend WAS called (cache miss triggers backend fallback)
	if mb.getCalls <= initialGetCalls {
		t.Errorf("Expected backend Get to be called on cache miss, but getCalls stayed at %d",
			mb.getCalls)
	}

	outStr := env.out.String()
	// Should return empty (no output) because key doesn't exist in backend either
	if strings.Contains(outStr, "password=") {
		t.Errorf("Expected empty output when credential doesn't exist, got: %q", outStr)
	}
	if strings.Contains(outStr, "username=") {
		t.Errorf("Expected empty output when credential doesn't exist, got: %q", outStr)
	}
}

func TestCredentialGet_AuditLoggingContract(t *testing.T) {
	tmpDir := t.TempDir()
	auditFile := filepath.Join(tmpDir, "git_credential_audit.jsonl")
	t.Setenv("LOCKSMITH_AUDIT_PATH", auditFile)

	env := newTestEnv()

	mc := env.app.Locksmith.Cache.(*mockCache)
	_ = mc.Set("git/github.com/auditeduser", locksmith.Secret{
		Value:     []byte("supersecretpassword"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	}, locksmith.DefaultCacheTTL)

	env.setIn("protocol=https\nhost=github.com\nusername=auditeduser\n\n")
	if err := env.exec("credential", "get"); err != nil {
		t.Fatalf("Failed to execute credential get: %v", err)
	}

	// Verify audit log
	f, err := os.Open(auditFile)
	if err != nil {
		t.Fatalf("CONTRACT VIOLATION: Git credential helper did not produce an audit file at %s: %v", auditFile, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	var events []audit.Event
	for scanner.Scan() {
		var ev audit.Event
		if err := json.Unmarshal(scanner.Bytes(), &ev); err == nil {
			events = append(events, ev)
		}
	}

	if len(events) == 0 {
		t.Fatal("CONTRACT VIOLATION: No audit events logged for git credential lookup!")
	}

	var found bool
	for _, ev := range events {
		if ev.SecretName == "git/github.com/auditeduser" {
			found = true
			if ev.Identity != "git-credential" {
				t.Errorf("Expected identity 'git-credential', got %q", ev.Identity)
			}
			if ev.Outcome != audit.OutcomeGranted {
				t.Errorf("Expected outcome GRANTED, got %s", ev.Outcome)
			}
			// Zero knowledge check
			if strings.Contains(ev.Reason, "supersecretpassword") {
				t.Error("CRITICAL: Secret value leaked in audit reason field!")
			}
		}
	}
	if !found {
		t.Fatal("CONTRACT VIOLATION: Expected audit entry for 'git/github.com/auditeduser' not found!")
	}
}
