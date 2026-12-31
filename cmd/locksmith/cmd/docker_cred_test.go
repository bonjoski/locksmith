package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

type dockerTestBackend struct {
	storage map[string][]byte
}

func (b *dockerTestBackend) Set(service, account string, data []byte, requireBiometrics bool) error {
	if b.storage == nil {
		b.storage = make(map[string][]byte)
	}
	b.storage[account] = append([]byte(nil), data...)
	return nil
}

func (b *dockerTestBackend) Get(service, account string, useBiometrics bool, prompt string) ([]byte, error) {
	v, ok := b.storage[account]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), v...), nil
}

func (b *dockerTestBackend) Delete(service, account string, useBiometrics bool, prompt string) error {
	if _, ok := b.storage[account]; !ok {
		return errors.New("not found")
	}
	delete(b.storage, account)
	return nil
}

func (b *dockerTestBackend) List(service string, useBiometrics bool, prompt string) ([]string, error) {
	keys := make([]string, 0, len(b.storage))
	for k := range b.storage {
		keys = append(keys, k)
	}
	return keys, nil
}

func TestDockerCred_LegacyMigration(t *testing.T) {
	env := newTestEnv()
	app := env.app

	backend := &dockerTestBackend{storage: make(map[string][]byte)}
	cache := &mockCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(cache)
	ls.Backend = backend
	ls.Service = "test-docker-cred"
	app.Locksmith = ls

	const serverURL = "https://ghcr.io"
	legacyKey := legacyDockerSecretKeyForServer(serverURL)
	primaryKey := dockerSecretKeyForServer(serverURL)
	if legacyKey == primaryKey {
		t.Fatal("expected SHA-512 primary key to differ from legacy SHA-256 key")
	}

	cred := DockerCredential{
		ServerURL: serverURL,
		Username:  "bonjo",
		Secret:    "ghp_legacy_docker_token_123456",
	}
	payload, err := json.Marshal(cred)
	if err != nil {
		t.Fatalf("marshal cred: %v", err)
	}
	forever := time.Now().Add(24 * time.Hour)
	if err := ls.SetWithBiometrics(legacyKey, append([]byte(nil), payload...), forever, false); err != nil {
		t.Fatalf("seed legacy docker key: %v", err)
	}
	if err := saveDockerServerIndex(app, map[string]string{serverURL: cred.Username}); err != nil {
		t.Fatalf("seed server index: %v", err)
	}

	// 1. Get must transparently read legacy SHA-256 entry, migrate to SHA-512, and remove legacy key.
	var out bytes.Buffer
	if err := handleDockerCredGet(app, strings.NewReader(serverURL), &out); err != nil {
		t.Fatalf("handleDockerCredGet on legacy SHA-256 entry failed: %v", err)
	}
	var got DockerCredential
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal get output: %v", err)
	}
	if got.Username != cred.Username || got.Secret != cred.Secret {
		t.Fatalf("unexpected migrated credential: %+v", got)
	}
	if _, ok := backend.storage[primaryKey]; !ok {
		t.Fatal("expected primary SHA-512 key to be populated in backend after migration")
	}
	if _, ok := backend.storage[legacyKey]; ok {
		t.Fatal("expected legacy SHA-256 key to be deleted from backend after transparent migration")
	}

	// 2. Re-seed legacy key and verify Erase cleans up BOTH primary SHA-512 and legacy SHA-256 keys.
	if err := ls.SetWithBiometrics(legacyKey, append([]byte(nil), payload...), forever, false); err != nil {
		t.Fatalf("re-seed legacy docker key: %v", err)
	}
	if err := handleDockerCredErase(app, strings.NewReader(serverURL)); err != nil {
		t.Fatalf("handleDockerCredErase failed: %v", err)
	}
	if _, ok := backend.storage[primaryKey]; ok {
		t.Fatal("expected primary SHA-512 key to be erased from backend")
	}
	if _, ok := backend.storage[legacyKey]; ok {
		t.Fatal("CRITICAL: erase orphaned legacy SHA-256 docker credential in backend")
	}
}
