package audit

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Outcome represents the authorization or lifecycle outcome of a secret access.
type Outcome string

const (
	OutcomeGranted Outcome = "GRANTED"
	OutcomeDenied  Outcome = "DENIED"
	OutcomeRevoked Outcome = "REVOKED"
)

// Event matches the Cockpit AuditEvent schema for zero-trust tracking.
type Event struct {
	ID          string  `json:"id"`
	TimestampMS int64   `json:"timestamp_ms"`
	SecretName  string  `json:"secret_name"`
	ClientPID   int     `json:"client_pid"`
	BinaryPath  string  `json:"binary_path"`
	BinaryHash  string  `json:"binary_hash"`
	Identity    string  `json:"identity"`
	Outcome     Outcome `json:"outcome"`
	Reason      string  `json:"reason,omitempty"`
}

var (
	procMu       sync.Mutex
	selfHashOnce sync.Once
	selfHash     string
	selfExePath  string
)

const maxAuditHashBytes = 512 << 20

// DefaultAuditPath returns the path to the persistent audit log file.
// Returns an empty string if neither LOCKSMITH_AUDIT_PATH nor a user home
// directory is available so callers fail closed rather than falling back to
// a shared temporary directory.
func DefaultAuditPath() string {
	if p := strings.TrimSpace(os.Getenv("LOCKSMITH_AUDIT_PATH")); p != "" {
		return filepath.Clean(p)
	}
	home, err := os.UserHomeDir()
	if err == nil && strings.TrimSpace(home) != "" {
		return filepath.Join(home, ".locksmith", "audit.jsonl")
	}
	return ""
}

// HashFile computes the sha512 checksum formatted as sha512:<128-hex>.
func HashFile(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", fmt.Errorf("empty file path")
	}
	clean := filepath.Clean(trimmed)
	if info, err := os.Stat(clean); err != nil {
		return "", err
	} else if !info.Mode().IsRegular() {
		return "", fmt.Errorf("audit: path %q is not a regular file", clean)
	}
	f, err := os.Open(clean)
	if err != nil {
		return "", err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("audit: path %q is not a regular file", clean)
	}

	h := sha512.New()
	n, err := io.Copy(h, io.LimitReader(f, maxAuditHashBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxAuditHashBytes {
		return "", fmt.Errorf("audit: file %q exceeds max hash size (%d bytes)", clean, maxAuditHashBytes)
	}
	return "sha512:" + hex.EncodeToString(h.Sum(nil)), nil
}

func getSelfBinaryInfo() (path string, hash string) {
	selfHashOnce.Do(func() {
		exe, err := os.Executable()
		if err == nil {
			selfExePath = exe
			if h, err := HashFile(exe); err == nil {
				selfHash = h
			}
		}
	})
	return selfExePath, selfHash
}

func defaultIdentity(binaryPath string) string {
	if id := os.Getenv("LOCKSMITH_AUDIT_IDENTITY"); id != "" {
		return id
	}
	base := filepath.Base(binaryPath)
	switch {
	case strings.Contains(base, "git-credential"):
		return "git-credential"
	case strings.Contains(base, "pinentry"):
		return "gpg:pinentry"
	case strings.Contains(base, "summon"):
		return "summon"
	case strings.Contains(base, "locksmith-cockpit"):
		return "cockpit"
	case base != "" && base != ".":
		return "cli:" + strings.TrimSuffix(base, filepath.Ext(base))
	default:
		return fmt.Sprintf("user:%d", os.Getuid())
	}
}

// Normalize populates any unset fields with system context.
func (e Event) Normalize() Event {
	if e.TimestampMS <= 0 {
		e.TimestampMS = time.Now().UnixMilli()
	}

	if e.ID == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		e.ID = fmt.Sprintf("aud-%d-%s", e.TimestampMS, hex.EncodeToString(b[:]))
	}

	if e.ClientPID <= 0 {
		e.ClientPID = os.Getpid()
	}

	exePath, exeHash := getSelfBinaryInfo()
	if e.BinaryPath == "" {
		e.BinaryPath = exePath
	}
	if e.BinaryHash == "" {
		if e.BinaryPath == exePath {
			e.BinaryHash = exeHash
		} else if e.BinaryPath != "" {
			if h, err := HashFile(e.BinaryPath); err == nil {
				e.BinaryHash = h
			}
		}
	}

	if e.Identity == "" {
		e.Identity = defaultIdentity(e.BinaryPath)
	}

	if e.Outcome == "" {
		e.Outcome = OutcomeGranted
	}

	return e
}

func parseAuditPath(path string) (clean, dir, base string, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", "", "", fmt.Errorf("audit: empty audit log path")
	}
	clean = filepath.Clean(trimmed)
	dir = filepath.Dir(clean)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", "", "", fmt.Errorf("audit: invalid audit log filename %q", path)
	}
	return clean, dir, base, nil
}

func openConfinedAuditFile(clean, dir, base string) (*os.Root, *os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, fmt.Errorf("audit: failed to create directory %q: %w", dir, err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("audit: failed to open directory root %q: %w", dir, err)
	}

	if info, err := root.Lstat(base); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, nil, fmt.Errorf("audit: refusing to write through symlink %q", clean)
		}
		if !info.Mode().IsRegular() {
			_ = root.Close()
			return nil, nil, fmt.Errorf("audit: path %q is not a regular file", clean)
		}
	} else if !os.IsNotExist(err) {
		_ = root.Close()
		return nil, nil, fmt.Errorf("audit: failed to stat log file %q: %w", clean, err)
	}

	f, err := root.OpenFile(base, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		_ = root.Close()
		return nil, nil, fmt.Errorf("audit: failed to open log file %q: %w", clean, err)
	}

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("audit: failed to stat opened log file %q: %w", clean, err)
		}
		return nil, nil, fmt.Errorf("audit: opened path %q is not a regular file", clean)
	}

	return root, f, nil
}

// WriteEvent writes an event directly to a designated log path with cross-process locking.
func WriteEvent(path string, ev Event) error {
	clean, dir, base, err := parseAuditPath(path)
	if err != nil {
		return err
	}

	ev = ev.Normalize()

	procMu.Lock()
	defer procMu.Unlock()

	root, f, err := openConfinedAuditFile(clean, dir, base)
	if err != nil {
		return err
	}
	defer root.Close()
	defer f.Close()

	if err := lockFile(f); err != nil {
		return fmt.Errorf("audit: failed to acquire file lock: %w", err)
	}
	defer func() {
		_ = unlockFile(f)
	}()

	line, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("audit: failed to marshal event: %w", err)
	}

	line = append(line, '\n')
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("audit: failed to append event: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("audit: failed to sync %q: %w", clean, err)
	}

	return nil
}

// Log writes an event to the default persistent audit log path.
func Log(ev Event) error {
	return WriteEvent(DefaultAuditPath(), ev)
}

// LogGranted logs an authorized secret access.
func LogGranted(secretName, identity, reason string) error {
	return Log(Event{
		SecretName: secretName,
		Identity:   identity,
		Outcome:    OutcomeGranted,
		Reason:     reason,
	})
}

// LogDenied logs a rejected or failed secret access attempt.
func LogDenied(secretName, identity, reason string) error {
	return Log(Event{
		SecretName: secretName,
		Identity:   identity,
		Outcome:    OutcomeDenied,
		Reason:     reason,
	})
}

// LogRevoked logs a lease expiration or secret deletion event.
func LogRevoked(secretName, identity, reason string) error {
	return Log(Event{
		SecretName: secretName,
		Identity:   identity,
		Outcome:    OutcomeRevoked,
		Reason:     reason,
	})
}
