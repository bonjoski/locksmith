//go:build !windows

package locksmith

import (
	"os"
	"syscall"
)

func socketOwnedByCurrentUser(info os.FileInfo) (bool, uint32, uint32) {
	wantUID := uint32(os.Getuid())
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return true, wantUID, wantUID
	}
	return st.Uid == wantUID, st.Uid, wantUID
}
