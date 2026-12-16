package protocol

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHashFileAndHashFileSHA256(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "dummy-bin")
	if err := os.WriteFile(binPath, []byte("locksmith-binary-payload"), 0o600); err != nil {
		t.Fatalf("failed to write test binary: %v", err)
	}

	sha512Sum, err := HashFile(binPath)
	if err != nil {
		t.Fatalf("HashFile failed: %v", err)
	}
	if !strings.HasPrefix(sha512Sum, "sha512:") || len(sha512Sum) != len("sha512:")+128 {
		t.Fatalf("unexpected sha512 format: %q", sha512Sum)
	}

	sha256Sum, err := HashFileSHA256(binPath)
	if err != nil {
		t.Fatalf("HashFileSHA256 failed: %v", err)
	}
	if !strings.HasPrefix(sha256Sum, "sha256:") || len(sha256Sum) != len("sha256:")+64 {
		t.Fatalf("unexpected sha256 format: %q", sha256Sum)
	}
}

func TestHashFileValidationErrors(t *testing.T) {
	for _, fn := range []func(string) (string, error){HashFile, HashFileSHA256} {
		if _, err := fn(""); err == nil {
			t.Fatal("expected error for empty path")
		}
		if _, err := fn("   "); err == nil {
			t.Fatal("expected error for whitespace path")
		}
		if _, err := fn(t.TempDir()); err == nil {
			t.Fatal("expected error for directory path")
		}
	}
}
