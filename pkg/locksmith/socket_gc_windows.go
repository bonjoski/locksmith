//go:build windows

package locksmith

import (
	"fmt"
	"os"

	"github.com/bonjoski/locksmith/v2/pkg/ux"
)

func gcUnixSocket(sockPath string) (*DaemonGCResult, error) {
	info, err := os.Lstat(sockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return &DaemonGCResult{
				SocketPath: sockPath,
				Removed:    false,
				Skipped:    true,
				Reason:     "socket path does not exist",
			}, nil
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "LOCKSMITH_GC_SYMLINK_REFUSED",
			Summary:        fmt.Sprintf("Refused to unlink symlink at %s", sockPath),
			RemediationCmd: "locksmith daemon status",
			WhyOneLiner:    "daemon gc only removes verified stale sockets, never symlinks.",
			ExitCode:       1,
		}
	}
	return &DaemonGCResult{
		SocketPath: sockPath,
		Removed:    false,
		Skipped:    true,
		Reason:     "Unix socket gc is not applicable on windows",
	}, nil
}
