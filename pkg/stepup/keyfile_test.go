package stepup

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestGetOrGenerateAttestationKey_FailClosedSymlinkAndPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission/symlink test applies to darwin/linux")
	}

	resetCache := func() {
		keyMu.Lock()
		cachedPrivKey = nil
		keyMu.Unlock()
	}
	t.Cleanup(resetCache)

	// 1. Symlinked attestation_mldsa87.key MUST fail closed without clobbering victim
	home1 := t.TempDir()
	t.Setenv("HOME", home1)
	resetCache()
	lsDir1 := filepath.Join(home1, ".locksmith")
	if err := os.MkdirAll(lsDir1, 0700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(home1, "victim.txt")
	if err := os.WriteFile(victim, []byte("DO-NOT-CLOBBER"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(lsDir1, "attestation_mldsa87.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := GetOrGenerateAttestationKey(); err == nil {
		t.Fatal("expected symlinked attestation_mldsa87.key to fail closed")
	}
	got, err := os.ReadFile(victim)
	if err != nil || string(got) != "DO-NOT-CLOBBER" {
		t.Fatalf("victim modified through symlink: %q err=%v", string(got), err)
	}

	// 2. World-readable 0644 key file MUST fail closed without overwriting
	home2 := t.TempDir()
	t.Setenv("HOME", home2)
	resetCache()
	lsDir2 := filepath.Join(home2, ".locksmith")
	if err := os.MkdirAll(lsDir2, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lsDir2, "attestation_mldsa87.key"), bytes.Repeat([]byte("A"), MLDSA87SeedSize), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := GetOrGenerateAttestationKey(); err == nil {
		t.Fatal("expected 0644 attestation_mldsa87.key to fail closed")
	}

	// 3. Clean cold-start creates 0600 32-byte ML-DSA-87 seed and reloads identically
	home3 := t.TempDir()
	t.Setenv("HOME", home3)
	resetCache()
	k1, err := GetOrGenerateAttestationKey()
	if err != nil {
		t.Fatalf("cold-start GetOrGenerateAttestationKey: %v", err)
	}
	resetCache()
	k2, err := GetOrGenerateAttestationKey()
	if err != nil {
		t.Fatalf("reload GetOrGenerateAttestationKey: %v", err)
	}
	if !bytes.Equal(k1.PublicKey().Bytes(), k2.PublicKey().Bytes()) {
		t.Fatal("reloaded ML-DSA-87 attestation key did not match persisted seed")
	}
}
