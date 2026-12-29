package protocol

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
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

func TestAdversarial_HashFileRejectsSymlinksAndAncestorSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix symlink test")
	}

	tmpDir := t.TempDir()
	realDir := filepath.Join(tmpDir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	target := filepath.Join(realDir, "bin")
	if err := os.WriteFile(target, []byte("payload"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}

	symFile := filepath.Join(realDir, "sym-bin")
	if err := os.Symlink(target, symFile); err != nil {
		t.Fatalf("symlink file: %v", err)
	}

	symDir := filepath.Join(tmpDir, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}

	for _, fn := range []func(string) (string, error){HashFile, HashFileSHA256} {
		if _, err := fn(symFile); err == nil {
			t.Fatalf("FAIL-OPEN: expected symlinked binary %q to be rejected", symFile)
		}
		if _, err := fn(filepath.Join(symDir, "bin")); err == nil {
			t.Fatalf("FAIL-OPEN: expected symlinked parent directory %q to be rejected", symDir)
		}
	}
}

func TestGetSocketPeerCred_RejectsNonUnixConn(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("unix peercred test")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, _, _, err := getSocketPeerCred(c1); err == nil {
		t.Fatal("expected non-unix net.Conn to fail closed")
	}
}
