//go:build windows

package cmd

import (
	"fmt"
	"os"
)

// On Windows, os.Lstat synthesizes POSIX mode bits (0777/0666) without owner UID/DACL
// semantics. Refuse dialing or removing existing Unix sockets fail-closed until native
// owner SID/DACL verification is implemented (matching pkg/locksmith/socket_gc_windows.go).
func verifySocketOwner(fi os.FileInfo, path string) error {
	if fi.Mode()&os.ModeSocket != 0 {
		return fmt.Errorf("unsafe Unix socket %s: owner SID verification is not supported on windows", path)
	}
	return nil
}

func verifySocketPerms(fi os.FileInfo, path string, expected uint32) error {
	if fi.Mode()&os.ModeSocket != 0 {
		return fmt.Errorf("unsafe Unix socket %s: POSIX mode verification (%04o) is not supported on windows", path, expected)
	}
	return nil
}

func verifySocketRemovalSupported() error {
	return fmt.Errorf("Unix socket removal is not supported on windows without owner SID/DACL verification")
}
