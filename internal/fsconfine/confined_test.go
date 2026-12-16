package fsconfine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOpenConfinedParentDir_RejectsNonDirAndSymlinkAncestors(t *testing.T) {
	tmpDir := t.TempDir()
	regularFile := filepath.Join(tmpDir, "not_a_dir")
	if err := os.WriteFile(regularFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, err := OpenConfinedParentDir(filepath.Join(regularFile, "sub"), 0o700, true); err == nil {
		t.Fatal("expected non-directory ancestor to be rejected")
	}

	if runtime.GOOS != "windows" {
		realDir := filepath.Join(tmpDir, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		symDir := filepath.Join(tmpDir, "sym")
		if err := os.Symlink(realDir, symDir); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := OpenConfinedParentDir(filepath.Join(symDir, "child"), 0o700, true); err == nil {
			t.Fatal("expected symlinked ancestor to be rejected")
		}
	}

	if runtime.GOOS == "darwin" {
		for _, sysRoot := range []string{"/var", "/tmp", "/etc"} {
			if !isAllowedSystemRootSymlink(sysRoot) {
				t.Errorf("expected Darwin system root symlink %s to be allowed", sysRoot)
			}
		}
		if isAllowedSystemRootSymlink("/Users") {
			t.Error("did not expect /Users to be treated as system root symlink")
		}
	}
}

func TestOpenConfinedRegularRead_RejectsDirAndMissing(t *testing.T) {
	tmpDir := t.TempDir()
	if _, _, _, err := OpenConfinedRegularRead(tmpDir); err == nil {
		t.Fatal("expected directory to be rejected")
	}
	if _, _, _, err := OpenConfinedRegularRead(filepath.Join(tmpDir, "missing")); err == nil {
		t.Fatal("expected missing file to be rejected")
	}
	filePath := filepath.Join(tmpDir, "ok.bin")
	if err := os.WriteFile(filePath, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	root, f, clean, err := OpenConfinedRegularRead(filePath)
	if err != nil {
		t.Fatalf("OpenConfinedRegularRead failed: %v", err)
	}
	_ = f.Close()
	_ = root.Close()
	if clean == "" {
		t.Fatal("expected non-empty cleaned path")
	}
}
