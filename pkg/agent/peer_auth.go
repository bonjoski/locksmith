package agent

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/protocol"
)

var (
	// ErrSymlinkSocketRefused indicates a symlink or non-socket pre-planted at the agent socket path.
	ErrSymlinkSocketRefused = errors.New("ssh-agent: refusing to bind or follow symlinked socket or directory")
	// ErrUnauthorizedPeer indicates a local process failed kernel peer attestation or caller allowlist verification.
	ErrUnauthorizedPeer = errors.New("ssh-agent: unauthorized local peer caller rejected")
)

// AgentConfig configures the hardened Locksmith SSH agent listener and caller policy (RFC-2026-11-28-72).
type AgentConfig struct {
	SocketPath      string   // Default: ~/.locksmith/ssh-agent.sock (0600, non-symlink parent verified)
	AllowedCallers  []string // Verified absolute executable paths (e.g. /usr/bin/ssh, /opt/homebrew/bin/ssh, /usr/bin/git)
	RequirePeerAuth bool     // Default true: verify LOCAL_PEERPID / SO_PEERCRED + proc_pidpath
	RequireEnclave  bool     // Prefer non-exportable Secure Enclave P-256 keys where supported

	// PeerInfoFunc overrides protocol.GetPeerInfo in unit/adversarial tests.
	PeerInfoFunc func(conn net.Conn) (*protocol.PeerCredentials, error)
}

// DefaultAllowedSSHCallers returns the standard OS/Homebrew SSH and Git client binaries
// permitted to dial ~/.locksmith/ssh-agent.sock when RequirePeerAuth is enabled.
func DefaultAllowedSSHCallers() []string {
	return []string{
		"/usr/bin/ssh",
		"/opt/homebrew/bin/ssh",
		"/usr/local/bin/ssh",
		"/usr/bin/git",
		"/opt/homebrew/bin/git",
		"/usr/local/bin/git",
		"/usr/bin/scp",
		"/opt/homebrew/bin/scp",
		"/usr/bin/sftp",
		"/opt/homebrew/bin/sftp",
		"/usr/bin/ssh-add",
		"/opt/homebrew/bin/ssh-add",
		"/usr/bin/ssh-keygen",
		"/opt/homebrew/bin/ssh-keygen",
	}
}

// DefaultSocketPath returns ~/.locksmith/ssh-agent.sock.
func DefaultSocketPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".locksmith", "ssh-agent.sock"), nil
}

// DefaultAgentConfig constructs a fail-closed SSH agent configuration with peer authentication enabled.
func DefaultAgentConfig() (AgentConfig, error) {
	sockPath, err := DefaultSocketPath()
	if err != nil {
		return AgentConfig{}, err
	}
	return AgentConfig{
		SocketPath:      sockPath,
		AllowedCallers:  DefaultAllowedSSHCallers(),
		RequirePeerAuth: true,
	}, nil
}

// ensureSecureDir verifies dir exists with 0700 permissions and is NOT a symlink.
func ensureSecureDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	fi, err := os.Lstat(cleanDir)
	if err != nil {
		if os.IsNotExist(err) {
			if mkErr := os.MkdirAll(cleanDir, 0700); mkErr != nil {
				return mkErr
			}
			fi, err = os.Lstat(cleanDir)
			if err != nil {
				return err
			}
		} else {
			return err
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %q is a symlink", ErrSymlinkSocketRefused, cleanDir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: path %q is not a directory", ErrSymlinkSocketRefused, cleanDir)
	}
	if fi.Mode().Perm()&0077 != 0 {
		if chErr := os.Chmod(cleanDir, 0700); chErr != nil {
			return fmt.Errorf("ssh-agent: failed to tighten directory permissions on %q: %w", cleanDir, chErr)
		}
	}
	return nil
}

// ListenSecureUnixSocket creates a 0600 Unix domain socket inside a verified 0700 non-symlink
// parent directory, refusing pre-planted symlinks or regular files fail-closed.
func ListenSecureUnixSocket(socketPath string) (net.Listener, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(socketPath))
	if cleanPath == "" || cleanPath == "." {
		return nil, errors.New("ssh-agent: socket path must not be empty")
	}

	parentDir := filepath.Dir(cleanPath)
	if err := ensureSecureDir(parentDir); err != nil {
		return nil, err
	}

	// Refuse pre-planted symlinks or non-socket files before removing stale socket
	if fi, err := os.Lstat(cleanPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %q is a symlink", ErrSymlinkSocketRefused, cleanPath)
		}
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%w: %q exists and is not a Unix socket", ErrSymlinkSocketRefused, cleanPath)
		}
		if rmErr := os.Remove(cleanPath); rmErr != nil {
			return nil, fmt.Errorf("ssh-agent: failed to remove stale socket %q: %w", cleanPath, rmErr)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("ssh-agent: failed to inspect socket path %q: %w", cleanPath, err)
	}

	listener, err := net.Listen("unix", cleanPath)
	if err != nil {
		return nil, fmt.Errorf("ssh-agent: failed to listen on %q: %w", cleanPath, err)
	}

	if err := os.Chmod(cleanPath, 0600); err != nil {
		_ = listener.Close()
		_ = os.Remove(cleanPath)
		return nil, fmt.Errorf("ssh-agent: failed to enforce 0600 permissions on %q: %w", cleanPath, err)
	}

	return listener, nil
}

// VerifyPeer attests the local Unix socket caller via kernel credentials (LOCAL_PEERPID/SO_PEERCRED
// + proc_pidpath) and validates its executable against cfg.AllowedCallers fail-closed.
func (a *LocksmithAgent) VerifyPeer(conn net.Conn) (*protocol.PeerCredentials, error) {
	if !a.cfg.RequirePeerAuth {
		return nil, nil
	}
	if len(a.cfg.AllowedCallers) == 0 {
		return nil, fmt.Errorf("%w: no allowed SSH callers configured", ErrUnauthorizedPeer)
	}

	peerFn := a.cfg.PeerInfoFunc
	if peerFn == nil {
		peerFn = protocol.GetPeerInfo
	}
	peer, err := peerFn(conn)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthorizedPeer, err)
	}
	if peer == nil || peer.PID <= 0 || strings.TrimSpace(peer.ExePath) == "" {
		return nil, fmt.Errorf("%w: incomplete kernel peer identity", ErrUnauthorizedPeer)
	}

	if err := locksmith.CheckBinaryAccessForExecutable(peer.ExePath, peer.ExeHash, a.cfg.AllowedCallers, nil); err != nil {
		return nil, fmt.Errorf("%w: pid=%d exe=%q: %v", ErrUnauthorizedPeer, peer.PID, peer.ExePath, err)
	}
	return peer, nil
}
