package locksmith

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type cacheConfigMockBackend struct {
	data     map[string][]byte
	getCalls int
}

func (m *cacheConfigMockBackend) Set(_, account string, data []byte, _ bool) error {
	if m.data == nil {
		m.data = make(map[string][]byte)
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	m.data[account] = cp
	return nil
}

func (m *cacheConfigMockBackend) Get(_, account string, _ bool, _ string) ([]byte, error) {
	m.getCalls++
	val := m.data[account]
	cp := make([]byte, len(val))
	copy(cp, val)
	return cp, nil
}

func (m *cacheConfigMockBackend) Delete(_, account string, _ bool, _ string) error {
	delete(m.data, account)
	return nil
}

func (m *cacheConfigMockBackend) List(_ string, _ bool, _ string) ([]string, error) {
	return nil, nil
}

type cacheConfigMockCache struct {
	items   map[string]Secret
	lastTTL time.Duration
}

func (c *cacheConfigMockCache) Set(key string, secret Secret, ttl time.Duration) error {
	if c.items == nil {
		c.items = make(map[string]Secret)
	}
	c.items[key] = secret
	c.lastTTL = ttl
	return nil
}

func (c *cacheConfigMockCache) Get(key string) (*Secret, error) {
	s, ok := c.items[key]
	if !ok {
		return nil, os.ErrNotExist
	}
	return &s, nil
}

func (c *cacheConfigMockCache) Delete(key string) error {
	delete(c.items, key)
	return nil
}

func (c *cacheConfigMockCache) IsExpired(key string, _ time.Duration) bool {
	_, ok := c.items[key]
	return !ok
}

func TestCacheConfigDefaultsAndCustomYAML(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)

	// 1. Defaults when config.yml does not exist
	defCfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig default failed: %v", err)
	}
	if defCfg.GetCacheTTL() != DefaultCacheTTL ||
		defCfg.GetBiometricReuseTTL() != DefaultBiometricReuseTTL ||
		defCfg.GetEnclaveSessionTTL() != DefaultEnclaveSessionTTL {
		t.Fatalf("unexpected defaults: cache=%v bio=%v enclave=%v",
			defCfg.GetCacheTTL(), defCfg.GetBiometricReuseTTL(), defCfg.GetEnclaveSessionTTL())
	}

	// 2. Custom config.yml values
	lsDir := filepath.Join(tmpHome, ".locksmith")
	if err := os.MkdirAll(lsDir, 0700); err != nil {
		t.Fatalf("mkdir .locksmith: %v", err)
	}
	customYAML := []byte("cache:\n  ttl: \"4h\"\n  biometric_reuse_ttl: \"3m\"\n  enclave_session_ttl: \"30m\"\n")
	defer func() {
		for i := range customYAML {
			customYAML[i] = 0
		}
	}()
	if err := os.WriteFile(filepath.Join(lsDir, "config.yml"), customYAML, 0600); err != nil {
		t.Fatalf("write config.yml: %v", err)
	}

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig custom failed: %v", err)
	}
	if cfg.GetCacheTTL() != 4*time.Hour ||
		cfg.GetBiometricReuseTTL() != 3*time.Minute ||
		cfg.GetEnclaveSessionTTL() != 30*time.Minute {
		t.Fatalf("unexpected custom TTLs: cache=%v bio=%v enclave=%v",
			cfg.GetCacheTTL(), cfg.GetBiometricReuseTTL(), cfg.GetEnclaveSessionTTL())
	}
}

func TestCacheConfigClampingAndDisable(t *testing.T) {
	// Excessive TTLs are clamped fail-safe
	bounded := &Config{
		Cache: CacheConfig{
			TTL:               "999h",
			BiometricReuseTTL: "99m",
			EnclaveSessionTTL: "48h",
		},
	}
	if bounded.GetCacheTTL() != MaxVaultCacheTTL ||
		bounded.GetBiometricReuseTTL() != MaxBiometricReuseTTL ||
		bounded.GetEnclaveSessionTTL() != MaxEnclaveSessionTTL {
		t.Fatalf("unexpected clamped TTLs: cache=%v bio=%v enclave=%v",
			bounded.GetCacheTTL(), bounded.GetBiometricReuseTTL(), bounded.GetEnclaveSessionTTL())
	}

	// Negative / zero / off disables caching cleanly
	disabled := &Config{
		Cache: CacheConfig{
			TTL:               "0",
			BiometricReuseTTL: "-5m",
			EnclaveSessionTTL: "off",
		},
	}
	if disabled.GetCacheTTL() != 0 || disabled.GetBiometricReuseTTL() != 0 || disabled.GetEnclaveSessionTTL() != 0 {
		t.Fatalf("expected all disabled/negative TTLs to resolve to 0, got cache=%v bio=%v enclave=%v",
			disabled.GetCacheTTL(), disabled.GetBiometricReuseTTL(), disabled.GetEnclaveSessionTTL())
	}
}

func TestLocksmithHonorsConfiguredCacheTTL(t *testing.T) {
	t.Setenv("LOCKSMITH_AUDIT_PATH", filepath.Join(t.TempDir(), "audit.jsonl"))

	secBytes, err := json.Marshal(Secret{
		Value:     []byte("cached-token-value"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	defer func() {
		for i := range secBytes {
			secBytes[i] = 0
		}
	}()

	mb := &cacheConfigMockBackend{data: map[string][]byte{"gpg/passphrase": secBytes}}
	mc := &cacheConfigMockCache{}
	ls := NewWithCache(mc)
	ls.Backend = mb
	ls.Config = &Config{Cache: CacheConfig{TTL: "4h"}}

	if _, err := ls.Get("gpg/passphrase"); err != nil {
		t.Fatalf("first Get failed: %v", err)
	}
	if mc.lastTTL != 4*time.Hour {
		t.Fatalf("expected cache Set TTL 4h, got %v", mc.lastTTL)
	}
	if _, err := ls.Get("gpg/passphrase"); err != nil {
		t.Fatalf("second Get failed: %v", err)
	}
	if mb.getCalls != 1 {
		t.Fatalf("expected second Get to hit cache (1 backend call), got %d", mb.getCalls)
	}

	// Setting cache.ttl = "0" disables caching completely
	ls.Config.Cache.TTL = "0"
	if _, err := ls.Get("gpg/passphrase"); err != nil {
		t.Fatalf("third Get (cache disabled) failed: %v", err)
	}
	if mb.getCalls != 2 {
		t.Fatalf("expected cache.ttl=0 to bypass cache (2 backend calls), got %d", mb.getCalls)
	}
}
