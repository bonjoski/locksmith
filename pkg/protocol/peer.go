package protocol

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const maxBinaryHashBytes = 512 << 20

func hashBinaryFile(path string, h hash.Hash, prefix string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", fmt.Errorf("peer: empty binary path")
	}
	clean := filepath.Clean(trimmed)
	if info, err := os.Stat(clean); err != nil {
		return "", fmt.Errorf("peer: failed to stat binary %q: %w", clean, err)
	} else if !info.Mode().IsRegular() {
		return "", fmt.Errorf("peer: binary path %q is not a regular file", clean)
	}
	f, err := os.Open(clean)
	if err != nil {
		return "", fmt.Errorf("peer: failed to open binary %q: %w", clean, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("peer: failed to stat binary %q: %w", clean, err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("peer: binary path %q is not a regular file", clean)
	}

	n, err := io.Copy(h, io.LimitReader(f, maxBinaryHashBytes+1))
	if err != nil {
		return "", fmt.Errorf("peer: failed to read binary %q: %w", clean, err)
	}
	if n > maxBinaryHashBytes {
		return "", fmt.Errorf("peer: binary %q exceeds max hash size (%d bytes)", clean, maxBinaryHashBytes)
	}
	return prefix + hex.EncodeToString(h.Sum(nil)), nil
}

// HashFile returns the SHA-512 hash of an executable binary at path formatted as sha512:<128-hex>.
func HashFile(path string) (string, error) {
	return hashBinaryFile(path, sha512.New(), "sha512:")
}

// HashFileSHA256 returns the legacy SHA-256 hash of an executable binary formatted as sha256:<64-hex>.
// Used strictly for fail-closed backward compatibility with pre-v3.6.0 sha256: binary access rules.
func HashFileSHA256(path string) (string, error) {
	return hashBinaryFile(path, sha256.New(), "sha256:")
}

// PeerCredentials holds validated OS identity information from a local socket.
type PeerCredentials struct {
	PID       int
	UID       uint32
	GID       uint32
	StartTime int64
	ExePath   string
	ExeHash   string
}

// GetPeerInfo gathers PID, start time, and binary path for an open connection.
func GetPeerInfo(conn net.Conn) (*PeerCredentials, error) {
	pid, uid, gid, err := getSocketPeerCred(conn)
	if err != nil {
		return nil, fmt.Errorf("peer: failed to get socket credentials: %w", err)
	}

	startTime, err := GetProcessStartTime(pid)
	if err != nil {
		return nil, fmt.Errorf("peer: failed to get start time for pid %d: %w", pid, err)
	}

	exePath, err := GetProcessExecutablePath(pid)
	if err != nil {
		return nil, fmt.Errorf("peer: failed to get executable path for pid %d: %w", pid, err)
	}

	exeHash, err := HashFile(exePath)
	if err != nil {
		return nil, fmt.Errorf("peer: failed to hash executable %q for pid %d: %w", exePath, pid, err)
	}

	return &PeerCredentials{
		PID:       pid,
		UID:       uid,
		GID:       gid,
		StartTime: startTime,
		ExePath:   exePath,
		ExeHash:   exeHash,
	}, nil
}
