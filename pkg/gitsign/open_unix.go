//go:build !windows

package gitsign

import (
	"os"
	"path/filepath"
	"syscall"
)

func openRegularFileNoBlock(path string) (*os.File, error) {
	return os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
