package cmd

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func TestCredentialStore_SkipsKeychainWriteWhenUnchanged(t *testing.T) {
	env := newTestEnv()

	// Pre-store a credential in cache and backend
	testPassword := "test-token-12345"
	mc := env.app.Locksmith.Cache.(*mockCache)
	mb := env.app.Locksmith.Backend.(*mockBackend)

	if mb.storage == nil {
		mb.storage = make(map[string][]byte)
	}

	secret := locksmith.Secret{
		Value:     []byte(testPassword),
		CreatedAt: time.Now(),
		ExpiresAt: time.Time{},
	}
	_ = mc.Set("git/test.example.com/testuser", secret, locksmith.DefaultCacheTTL)

	secretJSON, _ := json.Marshal(secret)
	mb.storage["git/test.example.com/testuser"] = secretJSON

	initialSetCalls := mb.setCalls

	env.setIn("protocol=https\nhost=test.example.com\nusername=testuser\npassword=test-token-12345\n\n")
	if err := env.exec("credential", "store"); err != nil {
		t.Fatalf("Failed to execute credential store: %v", err)
	}

	if mb.setCalls != initialSetCalls {
		t.Errorf("Expected backend Set to NOT be called when credential is unchanged, but setCalls went from %d to %d",
			initialSetCalls, mb.setCalls)
	}

	cached, err := mc.Get("git/test.example.com/testuser")
	if err != nil || cached == nil {
		t.Error("Expected cache to be refreshed")
	}
	if string(cached.Value) != testPassword {
		t.Errorf("Expected cached password %q, got %q", testPassword, string(cached.Value))
	}
}

func TestCredentialStore_WritesKeychainWhenChanged(t *testing.T) {
	env := newTestEnv()

	oldPassword := "old-token"
	newPassword := "new-token-67890"
	mc := env.app.Locksmith.Cache.(*mockCache)
	mb := env.app.Locksmith.Backend.(*mockBackend)

	if mb.storage == nil {
		mb.storage = make(map[string][]byte)
	}

	oldSecret := locksmith.Secret{
		Value:     []byte(oldPassword),
		CreatedAt: time.Now(),
		ExpiresAt: time.Time{},
	}
	_ = mc.Set("git/test.example.com/testuser", oldSecret, locksmith.DefaultCacheTTL)

	oldSecretJSON, _ := json.Marshal(oldSecret)
	mb.storage["git/test.example.com/testuser"] = oldSecretJSON

	initialSetCalls := mb.setCalls

	env.setIn("protocol=https\nhost=test.example.com\nusername=testuser\npassword=new-token-67890\n\n")
	if err := env.exec("credential", "store"); err != nil {
		t.Fatalf("Failed to execute credential store: %v", err)
	}

	if mb.setCalls == initialSetCalls {
		t.Error("Expected backend Set to be called when credential changed, but it was not")
	}

	storedData := mb.storage["git/test.example.com/testuser"]
	var storedSecret locksmith.Secret
	if err := json.Unmarshal(storedData, &storedSecret); err != nil {
		t.Fatalf("Failed to unmarshal stored secret: %v", err)
	}
	if string(storedSecret.Value) != newPassword {
		t.Errorf("Expected new password %q in backend, got %q",
			newPassword, string(storedSecret.Value))
	}
}
