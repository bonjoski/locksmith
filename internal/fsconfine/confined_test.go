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
			root, err := OpenConfinedParentDir(sysRoot, 0o700, false)
			if err != nil {
				t.Errorf("expected Darwin system root symlink %s to be allowed: %v", sysRoot, err)
				continue
			}
			_ = root.Close()
		}
		// Non-system root symlink outside /var, /tmp, /etc must still fail closed.
		nonSysLink := filepath.Join(tmpDir, "non_sys_link")
		if err := os.Symlink("/Users", nonSysLink); err == nil {
			if _, err := OpenConfinedParentDir(nonSysLink, 0o700, false); err == nil {
				t.Error("expected non-system symlink to /Users to fail closed")
			}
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
	if runtime.GOOS != "windows" {
		symFile := filepath.Join(tmpDir, "sym.bin")
		if err := os.Symlink(filePath, symFile); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, _, _, err := OpenConfinedRegularRead(symFile); err == nil {
			t.Fatal("expected symlink file to be rejected")
		}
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
