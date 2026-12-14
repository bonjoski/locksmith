//go:build windows

package cmd

import "os"

func verifySocketOwner(fi os.FileInfo, path string) error {
	return nil
}
