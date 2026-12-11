//go:build windows

package locksmith

import "os"

func socketOwnedByCurrentUser(_ os.FileInfo) (bool, uint32, uint32) {
	return true, 0, 0
}
