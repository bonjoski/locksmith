//go:build !windows

package locksmith

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/protocol"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"golang.org/x/sys/unix"
)

func validateSocketForGC(sockPath string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return &ux.FixForwardError{
			Tool: "locksmith", Code: "LOCKSMITH_GC_SYMLINK_REFUSED",
			Summary:        fmt.Sprintf("Refused to unlink symlink at %s (fail-closed)", sockPath),
			RemediationCmd: "locksmith daemon status",
			WhyOneLiner:    "daemon gc only removes verified stale Unix domain sockets, never symlinks.",
			References:     []string{"CWE-59"}, ExitCode: 1,
		}
	}
	if info.Mode()&os.ModeSocket == 0 {
		return &ux.FixForwardError{
			Tool: "locksmith", Code: "LOCKSMITH_GC_NOT_SOCKET",
			Summary:        fmt.Sprintf("Refused to unlink non-socket path %s (mode %s)", sockPath, info.Mode().String()),
			RemediationCmd: "locksmith daemon status",
			WhyOneLiner:    "daemon gc refuses to remove regular files or directories to prevent arbitrary file deletion.",
			ExitCode:       1,
		}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Getuid()) {
		return &ux.FixForwardError{
			Tool: "locksmith", Code: "LOCKSMITH_GC_UID_MISMATCH",
			Summary:        fmt.Sprintf("Refused to unlink socket %s owned by UID %d (expected %d)", sockPath, st.Uid, os.Getuid()),
			RemediationCmd: "locksmith daemon status",
			WhyOneLiner:    "daemon gc only cleans up sockets owned by the current local user.",
			ExitCode:       1,
		}
	}
	if info.Mode().Perm()&0077 != 0 {
		return &ux.FixForwardError{
			Tool: "locksmith", Code: "LOCKSMITH_GC_INSECURE_PERMS",
			Summary:        fmt.Sprintf("Refused to unlink socket %s with unexpected permissions %04o (expected 0600)", sockPath, info.Mode().Perm()),
			RemediationCmd: "locksmith doctor",
			WhyOneLiner:    "Permissive socket modes indicate potential tampering; inspect manually before removal.",
			ExitCode:       1,
		}
	}
	return nil
}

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
	if vErr := validateSocketForGC(sockPath, info); vErr != nil {
		return nil, vErr
	}

	// Acquire non-blocking flock on a sibling lockfile to serialize N=8 concurrent daemon gc runs.
	lockPath := filepath.Join(filepath.Dir(sockPath), ".locksmith-gc.lock")
	lockFD, lockErr := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW, 0600)
	if lockErr != nil {
		return nil, fmt.Errorf("daemon gc: failed to open lockfile %s: %w", lockPath, lockErr)
	}
	defer func() {
		_ = unix.Flock(lockFD, unix.LOCK_UN)
		_ = unix.Close(lockFD)
	}()
	if flockErr := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); flockErr != nil {
		return &DaemonGCResult{
			SocketPath: sockPath,
			Removed:    false,
			Skipped:    true,
			Reason:     "another daemon gc operation holds the lock",
		}, nil
	}

	// Re-stat under lock (TOCTOU guard) and check whether a live daemon is listening.
	info2, err := os.Lstat(sockPath)
	if err != nil {
		if os.IsNotExist(err) {
			return &DaemonGCResult{
				SocketPath: sockPath,
				Removed:    false,
				Skipped:    true,
				Reason:     "socket already cleaned up",
			}, nil
		}
		return nil, err
	}
	if info2.Mode()&os.ModeSymlink != 0 || info2.Mode()&os.ModeSocket == 0 || info2.Mode().Perm()&0077 != 0 {
		return nil, &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "LOCKSMITH_GC_TOCTOU_REFUSED",
			Summary:        fmt.Sprintf("Aborted daemon gc: %s changed type or permissions under lock", sockPath),
			RemediationCmd: "locksmith daemon status",
			WhyOneLiner:    "Fail-closed TOCTOU check aborted socket cleanup.",
			ExitCode:       1,
		}
	}

	if liveRes := checkLiveDaemonSocket(sockPath); liveRes != nil {
		return liveRes, nil
	}

	if rmErr := os.Remove(sockPath); rmErr != nil && !os.IsNotExist(rmErr) {
		return nil, fmt.Errorf("daemon gc: failed to remove stale socket %s: %w", sockPath, rmErr)
	}

	// Also clean up compat relative symlink in the same directory if it directly targets this socket base name.
	cleanCompatSymlinkIfMatching(filepath.Dir(sockPath), filepath.Base(sockPath))

	return &DaemonGCResult{
		SocketPath: sockPath,
		Removed:    true,
		Reason:     "removed verified stale 0600 daemon socket",
	}, nil
}

func checkLiveDaemonSocket(sockPath string) *DaemonGCResult {
	conn, err := net.DialTimeout("unix", sockPath, 50*time.Millisecond)
	if err != nil {
		return nil
	}
	peer, _ := protocol.GetPeerInfo(conn)
	_ = conn.Close()
	pidNote := "live daemon active"
	if peer != nil && peer.PID > 0 {
		pidNote = fmt.Sprintf("live daemon active (PID %d)", peer.PID)
	}
	return &DaemonGCResult{
		SocketPath: sockPath,
		Removed:    false,
		Skipped:    true,
		Reason:     pidNote + "; refusing to unlink live socket",
	}
}

func cleanCompatSymlinkIfMatching(dir, base string) {
	var compat string
	switch base {
	case "locksmithd.sock":
		compat = filepath.Join(dir, "locksmith.sock")
	case "locksmith.sock":
		compat = filepath.Join(dir, "locksmithd.sock")
	default:
		return
	}
	fi, err := os.Lstat(compat)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return
	}
	target, err := os.Readlink(compat)
	if err == nil && target == base {
		_ = os.Remove(compat)
	}
}
