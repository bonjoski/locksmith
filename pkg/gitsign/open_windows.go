//go:build windows

package gitsign

import (
	"fmt"
	"os"
	"path/filepath"
)

func openRegularFileNoBlock(path string) (*os.File, error) {
	clean := filepath.Clean(path)
	lfi, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("gitsign: refusing symlinked file %q", clean)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("gitsign: %s is not a regular file", clean)
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !os.SameFile(lfi, fi) || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("gitsign: %s is not a regular file or identity changed", clean)
	}
	return f, nil
}
