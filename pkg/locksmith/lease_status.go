package locksmith

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/protocol"
)

// LeaseStatus reports read-only lease and daemon metadata.
// It NEVER returns secret bytes and NEVER triggers Touch ID.
type LeaseStatus struct {
	DaemonReachable bool   `json:"daemon_reachable"`
	SocketPath      string `json:"socket_path"`
	ActiveLease     bool   `json:"active_lease"`
	RemainingSec    int64  `json:"remaining_seconds"`
	BurstRemaining  int    `json:"burst_remaining"`
	ActiveLeases    int    `json:"active_leases,omitempty"`
	PID             int    `json:"pid,omitempty"`
}

// DaemonGCResult reports the outcome of `locksmith daemon gc`.
type DaemonGCResult struct {
	SocketPath string `json:"socket_path"`
	Removed    bool   `json:"removed"`
	Skipped    bool   `json:"skipped,omitempty"`
	Reason     string `json:"reason"`
}

// DaemonHealthResult reports the outcome of `locksmith daemon health`.
type DaemonHealthResult struct {
	Healthy         bool   `json:"healthy"`
	DaemonReachable bool   `json:"daemon_reachable"`
	SocketPath      string `json:"socket_path"`
	ProtocolVersion string `json:"protocol_version,omitempty"`
	PID             int    `json:"pid,omitempty"`
	Details         string `json:"details"`
}

func resolveDaemonSocketPath(socketPath string) string {
	if s := strings.TrimSpace(socketPath); s != "" {
		return s
	}
	return DefaultSocketPath()
}

// ProbeLeaseStatus performs a fast, read-only IPC probe against the local daemon socket.
// It completes in <100ms, never triggers biometrics, and never returns secret values.
func ProbeLeaseStatus(socketPath string) LeaseStatus {
	sock := resolveDaemonSocketPath(socketPath)
	base := LeaseStatus{
		DaemonReachable: false,
		SocketPath:      sock,
		ActiveLease:     false,
		RemainingSec:    0,
		BurstRemaining:  0,
	}

	if _, err := os.Lstat(sock); err != nil {
		return base
	}

	conn, err := net.DialTimeout("unix", sock, 100*time.Millisecond)
	if err != nil {
		return base
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(150 * time.Millisecond))

	if err := json.NewEncoder(conn).Encode(map[string]any{"action": protocol.ActionStatus}); err != nil {
		return base
	}

	var status LeaseStatus
	if err := json.NewDecoder(conn).Decode(&status); err != nil {
		return base
	}
	status.DaemonReachable = true
	if status.SocketPath == "" {
		status.SocketPath = sock
	}
	return status
}

// PingDaemon checks daemon liveness via the ping IPC action without triggering biometrics.
func PingDaemon(socketPath string) DaemonHealthResult {
	sock := resolveDaemonSocketPath(socketPath)
	res := DaemonHealthResult{
		Healthy:         false,
		DaemonReachable: false,
		SocketPath:      sock,
	}
	if _, err := os.Lstat(sock); err != nil {
		res.Details = "daemon socket does not exist"
		return res
	}
	conn, err := net.DialTimeout("unix", sock, 100*time.Millisecond)
	if err != nil {
		res.Details = "daemon socket exists but refused connection (stale socket)"
		return res
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(150 * time.Millisecond))

	if err := json.NewEncoder(conn).Encode(map[string]any{"action": protocol.ActionPing}); err != nil {
		res.Details = fmt.Sprintf("failed to send ping: %v", err)
		return res
	}
	var resp struct {
		Status  string `json:"status"`
		Version string `json:"version"`
		PID     int    `json:"pid"`
		Error   string `json:"error"`
	}
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		res.Details = fmt.Sprintf("invalid ping response: %v", err)
		return res
	}
	if resp.Status != "PONG" {
		res.Details = fmt.Sprintf("unexpected daemon response: %s %s", resp.Status, resp.Error)
		return res
	}
	res.Healthy = true
	res.DaemonReachable = true
	res.ProtocolVersion = resp.Version
	res.PID = resp.PID
	res.Details = "daemon is healthy and responding to PONG"
	return res
}

// RevokeAllLeases revokes all active leases and session tokens on the local daemon.
func RevokeAllLeases(socketPath string) (revoked int, reachable bool, err error) {
	sock := resolveDaemonSocketPath(socketPath)
	if _, statErr := os.Lstat(sock); statErr != nil {
		return 0, false, nil
	}
	conn, dialErr := net.DialTimeout("unix", sock, 150*time.Millisecond)
	if dialErr != nil {
		return 0, false, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))

	if encErr := json.NewEncoder(conn).Encode(map[string]any{"action": protocol.ActionRevokeAll}); encErr != nil {
		return 0, true, encErr
	}
	var resp struct {
		Status       string `json:"status"`
		RevokedCount int    `json:"revoked_count"`
		Error        string `json:"error"`
	}
	if decErr := json.NewDecoder(conn).Decode(&resp); decErr != nil {
		return 0, true, decErr
	}
	if resp.Error != "" {
		return 0, true, fmt.Errorf("daemon revoke_all failed: %s", resp.Error)
	}
	return resp.RevokedCount, true, nil
}

// StopDaemon requests a graceful shutdown from the resident daemon over its authenticated UDS.
func StopDaemon(socketPath string) (pid int, reachable bool, err error) {
	sock := resolveDaemonSocketPath(socketPath)
	if _, statErr := os.Lstat(sock); statErr != nil {
		return 0, false, nil
	}
	conn, dialErr := net.DialTimeout("unix", sock, 150*time.Millisecond)
	if dialErr != nil {
		return 0, false, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))

	if encErr := json.NewEncoder(conn).Encode(map[string]any{"action": protocol.ActionShutdown}); encErr != nil {
		return 0, true, encErr
	}
	var resp struct {
		Status   string `json:"status"`
		Stopping bool   `json:"stopping"`
		PID      int    `json:"pid"`
		Error    string `json:"error"`
	}
	if decErr := json.NewDecoder(conn).Decode(&resp); decErr != nil {
		return 0, true, decErr
	}
	if resp.Error != "" {
		return 0, true, fmt.Errorf("daemon shutdown failed: %s", resp.Error)
	}
	return resp.PID, true, nil
}

// GCDaemonSocket safely removes a stale Unix daemon socket after verifying os.Lstat,
// ModeSocket, owner UID, 0600 permissions, non-blocking flock, and dead-listener dial.
func GCDaemonSocket(socketPath string) (*DaemonGCResult, error) {
	sock := resolveDaemonSocketPath(socketPath)
	return gcUnixSocket(sock)
}
