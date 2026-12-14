//go:build !windows

package cmd

import (
	"fmt"
	"os"
	"syscall"
)

func verifySocketOwner(fi os.FileInfo, path string) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot verify owner UID for %s", path)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("socket %s owned by uid %d (expected %d)", path, st.Uid, os.Getuid())
	}
	return nil
}
