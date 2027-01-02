package locksmith

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/bonjoski/locksmith/v2/pkg/protocol"
	"github.com/bonjoski/locksmith/v2/pkg/stepup"
)

const (
	// DefaultMaxDaemonConns caps concurrent IPC connections accepted by DaemonServer.
	DefaultMaxDaemonConns = 64
	// DefaultDaemonReadTimeout bounds per-request frame reads.
	DefaultDaemonReadTimeout = 10 * time.Second
	// DefaultDaemonWriteTimeout bounds per-response frame writes.
	DefaultDaemonWriteTimeout = 10 * time.Second
)

// DefaultSocketPath returns the standard user-scoped Unix socket path.
func DefaultSocketPath() string {
	if sock := os.Getenv("LOCKSMITH_SOCKET"); sock != "" {
		return sock
	}
	if sock := os.Getenv("LOCKSMITH_SOCK"); sock != "" {
		return sock
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".locksmith", "locksmithd.sock")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("locksmithd-%d.sock", os.Getuid()))
}

// DaemonServer manages the local IPC socket listener and routes incoming
// requests to the LeaseManager.
type DaemonServer struct {
	mu                sync.Mutex
	lm                *LeaseManager
	socketPath        string
	listener          net.Listener
	closed            bool
	maxConns          int
	readTimeout       time.Duration
	writeTimeout      time.Duration
	connSem           *semaphore.Weighted
	rejectedConns     atomic.Int64
	activeConns       map[net.Conn]struct{}
	wg                sync.WaitGroup
	StepUpPublicKey   *mldsa.PublicKey
	SessionAuthorizer func(peer *protocol.PeerCredentials, allowedSecrets []string) error
	usedStepUpJTIs    map[string]int64
}

// NewDaemonServer initializes a DaemonServer with the provided LeaseManager.
func NewDaemonServer(lm *LeaseManager, socketPath string) *DaemonServer {
	if socketPath == "" {
		socketPath = DefaultSocketPath()
	}
	return &DaemonServer{
		lm:             lm,
		socketPath:     socketPath,
		maxConns:       DefaultMaxDaemonConns,
		readTimeout:    DefaultDaemonReadTimeout,
		writeTimeout:   DefaultDaemonWriteTimeout,
		connSem:        semaphore.NewWeighted(DefaultMaxDaemonConns),
		activeConns:    make(map[net.Conn]struct{}),
		usedStepUpJTIs: make(map[string]int64),
	}
}

// WithMaxConns overrides the maximum concurrent IPC connection cap prior to ListenAndServe.
func (s *DaemonServer) WithMaxConns(maxConns int) *DaemonServer {
	if maxConns <= 0 {
		return s
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxConns = maxConns
	s.connSem = semaphore.NewWeighted(int64(maxConns))
	return s
}

// WithTimeouts overrides per-frame read and write deadlines prior to ListenAndServe.
func (s *DaemonServer) WithTimeouts(readTimeout, writeTimeout time.Duration) *DaemonServer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if readTimeout > 0 {
		s.readTimeout = readTimeout
	}
	if writeTimeout > 0 {
		s.writeTimeout = writeTimeout
	}
	return s
}

// RejectedConns returns the total number of connections shed at the concurrency cap.
func (s *DaemonServer) RejectedConns() int64 {
	return s.rejectedConns.Load()
}

// SocketPath returns the configured socket location.
func (s *DaemonServer) SocketPath() string {
	return s.socketPath
}

func removeIfExists(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// removeIfSameFile unlinks path only when its current Lstat inode matches expected,
// preventing delayed shutdown cleanup from removing a replacement daemon's live socket.
func removeIfSameFile(path string, expected os.FileInfo) {
	if path == "" || expected == nil {
		return
	}
	cur, err := os.Lstat(path)
	if err != nil {
		return
	}
	if !os.SameFile(expected, cur) {
		return
	}
	_ = os.Remove(path)
}

func (s *DaemonServer) untrackConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.activeConns, conn)
	s.mu.Unlock()
}

// ListenAndServe creates the socket and serves client connections until ctx is cancelled.
func setupCompatSymlink(dir, socketPath string) string {
	base := filepath.Base(socketPath)
	var compatSymlink string
	if base == "locksmithd.sock" {
		compatSymlink = filepath.Join(dir, "locksmith.sock")
	} else if base == "locksmith.sock" {
		compatSymlink = filepath.Join(dir, "locksmithd.sock")
	}
	if compatSymlink != "" {
		if rmErr := removeIfExists(compatSymlink); rmErr == nil {
			if symErr := os.Symlink(base, compatSymlink); symErr != nil {
				return ""
			}
			return compatSymlink
		}
	}
	return ""
}

func setupSocketListener(socketPath string) (net.Listener, string, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", fmt.Errorf("daemon: failed to create socket dir %q: %w", dir, err)
	}

	// Remove stale socket if not active
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		if conn, dialErr := net.Dial("unix", socketPath); dialErr == nil {
			_ = conn.Close()
			return nil, "", fmt.Errorf("daemon: another Locksmith daemon is already running at %s", socketPath)
		}
	}

	l, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, "", fmt.Errorf("daemon: failed to listen on socket %s: %w", socketPath, err)
	}

	// Restrict permissions to owner-only (0600); fail closed if Chmod fails
	if err := os.Chmod(socketPath, 0600); err != nil {
		_ = l.Close()
		_ = removeIfExists(socketPath)
		return nil, "", fmt.Errorf("daemon: failed to restrict socket permissions on %s: %w", socketPath, err)
	}

	compatSymlink := setupCompatSymlink(dir, socketPath)
	return l, compatSymlink, nil
}

func lstatOptional(path string) os.FileInfo {
	if path == "" {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil
	}
	return info
}

func (s *DaemonServer) trackAcceptedConn(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.activeConns == nil {
		s.activeConns = make(map[net.Conn]struct{})
	}
	s.activeConns[conn] = struct{}{}
	s.wg.Add(1)
	return true
}

func (s *DaemonServer) ListenAndServe(ctx context.Context) error {
	l, compatSymlink, err := setupSocketListener(s.socketPath)
	if err != nil {
		return err
	}

	sockInfo := lstatOptional(s.socketPath)
	symlinkInfo := lstatOptional(compatSymlink)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		removeIfSameFile(compatSymlink, symlinkInfo)
		removeIfSameFile(s.socketPath, sockInfo)
		return nil
	}
	s.listener = l
	if s.connSem == nil {
		mc := s.maxConns
		if mc <= 0 {
			mc = DefaultMaxDaemonConns
		}
		s.connSem = semaphore.NewWeighted(int64(mc))
	}
	sem := s.connSem
	readTimeout := s.readTimeout
	writeTimeout := s.writeTimeout
	s.mu.Unlock()
	if readTimeout <= 0 {
		readTimeout = DefaultDaemonReadTimeout
	}
	if writeTimeout <= 0 {
		writeTimeout = DefaultDaemonWriteTimeout
	}

	defer func() {
		_ = l.Close()
		removeIfSameFile(compatSymlink, symlinkInfo)
		removeIfSameFile(s.socketPath, sockInfo)
		s.wg.Wait()
	}()

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()

	for {
		conn, err := l.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		if !sem.TryAcquire(1) {
			s.rejectedConns.Add(1)
			_ = conn.Close()
			continue
		}

		if !s.trackAcceptedConn(conn) {
			sem.Release(1)
			_ = conn.Close()
			return nil
		}

		go func(c net.Conn) {
			defer s.wg.Done()
			defer sem.Release(1)
			defer s.untrackConn(c)
			s.handleConnection(c, readTimeout, writeTimeout)
		}(conn)
	}
}

func (s *DaemonServer) handleConnection(conn net.Conn, readTimeout, writeTimeout time.Duration) {
	defer conn.Close()

	// Refresh per-frame read deadline to bound slow/stalled clients without clearing it indefinitely.
	if err := conn.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
		return
	}

	peer, err := protocol.GetPeerInfo(conn)
	if err != nil {
		if setErr := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); setErr != nil {
			return
		}
		writeJSONError(conn, fmt.Sprintf("failed to authenticate peer: %v", err))
		return
	}

	// Decode a single bounded JSON request (128 KiB ceiling accommodates 64 KiB DSSE PAE
	// base64 payloads and 6.6 KiB ML-DSA-87 step-up tokens without SOCK_STREAM short-read truncation).
	const maxDaemonRequestBytes = 128 * 1024
	lr := io.LimitReader(conn, maxDaemonRequestBytes+1)
	var rawPayload json.RawMessage
	if err := json.NewDecoder(lr).Decode(&rawPayload); err != nil {
		if errors.Is(err, io.EOF) {
			return
		}
		if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
			return
		}
		if setErr := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); setErr != nil {
			return
		}
		writeJSONError(conn, "malformed JSON request")
		return
	}
	if len(rawPayload) > maxDaemonRequestBytes {
		if setErr := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); setErr != nil {
			return
		}
		writeJSONError(conn, "request exceeds maximum size")
		return
	}
	if len(rawPayload) == 0 {
		return
	}
	payload := []byte(rawPayload)

	// Determine action
	var baseReq struct {
		Action protocol.Action `json:"action"`
	}
	if err := json.Unmarshal(payload, &baseReq); err != nil {
		if setErr := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); setErr != nil {
			return
		}
		writeJSONError(conn, "malformed JSON request")
		return
	}

	// Keep write deadlines refreshed on each Write so slow interactive auth prompts never expire writes early.
	s.dispatchAction(&writeDeadlineConn{Conn: conn, writeTimeout: writeTimeout}, baseReq.Action, payload, peer)
}

type writeDeadlineConn struct {
	net.Conn
	writeTimeout time.Duration
}

func (w *writeDeadlineConn) Write(p []byte) (int, error) {
	if w.writeTimeout > 0 {
		if err := w.SetWriteDeadline(time.Now().Add(w.writeTimeout)); err != nil {
			return 0, err
		}
	}
	return w.Conn.Write(p)
}

func (s *DaemonServer) dispatchAction(conn net.Conn, action protocol.Action, payload []byte, peer *protocol.PeerCredentials) {
	switch action {
	case protocol.ActionPing:
		s.handlePing(conn)
	case protocol.ActionStatus:
		s.handleStatus(conn)
	case protocol.ActionRevokeAll:
		s.handleRevokeAll(conn, peer)
	case protocol.ActionShutdown:
		s.handleShutdown(conn, peer)
	case protocol.ActionRequestLease:
		s.handleRequestLease(conn, payload, peer)
	case protocol.ActionRevokeLease:
		s.handleRevokeLease(conn, payload, peer)
	case protocol.ActionCreateSession:
		s.handleCreateSession(conn, payload, peer)
	case protocol.ActionRevokeSession:
		s.handleRevokeSession(conn, payload)
	case protocol.ActionListLeases:
		s.handleListLeases(conn)
	case protocol.ActionSignDSSE:
		s.handleSignDSSE(conn, payload, peer)
	case protocol.ActionGetSessionPubKey:
		s.handleGetSessionPubKey(conn, payload, peer)
	case protocol.ActionMintOpaqueLease:
		s.handleMintOpaqueLease(conn, payload, peer)
	case protocol.ActionRedeemOpaqueLease:
		s.handleRedeemOpaqueLease(conn, payload, peer)
	default:
		writeJSONError(conn, fmt.Sprintf("unsupported action %q", action))
	}
}

func (s *DaemonServer) handlePing(conn net.Conn) {
	_ = json.NewEncoder(conn).Encode(map[string]any{
		"status":  "PONG",
		"version": protocol.ProtocolVersion,
		"pid":     os.Getpid(),
	})
}

func (s *DaemonServer) handleStatus(conn net.Conn) {
	activeLease, remainingSec, activeCount, burstRemaining := s.lm.LeaseSummary()
	_ = json.NewEncoder(conn).Encode(LeaseStatus{
		DaemonReachable: true,
		SocketPath:      s.socketPath,
		ActiveLease:     activeLease,
		RemainingSec:    remainingSec,
		BurstRemaining:  burstRemaining,
		ActiveLeases:    activeCount,
		PID:             os.Getpid(),
	})
}

func (s *DaemonServer) authorizeControlPeer(peer *protocol.PeerCredentials) error {
	if peer == nil || peer.PID <= 0 {
		return errors.New("peer credentials required for daemon control action")
	}
	if s.lm != nil {
		return CheckBinaryAccessForExecutable(peer.ExePath, peer.ExeHash, s.lm.opts.AllowBinaries, s.lm.opts.DenyBinaries)
	}
	return nil
}

func (s *DaemonServer) handleRevokeAll(conn net.Conn, peer *protocol.PeerCredentials) {
	if err := s.authorizeControlPeer(peer); err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	revoked := 0
	if s.lm != nil {
		revoked = s.lm.RevokeAll()
	}
	_ = json.NewEncoder(conn).Encode(map[string]any{
		"status":        "OK",
		"revoked_count": revoked,
	})
}

func (s *DaemonServer) handleShutdown(conn net.Conn, peer *protocol.PeerCredentials) {
	if err := s.authorizeControlPeer(peer); err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(map[string]any{
		"status":   "OK",
		"stopping": true,
		"pid":      os.Getpid(),
	})
	go func() {
		time.Sleep(15 * time.Millisecond)
		_ = s.Close()
	}()
}

func (s *DaemonServer) handleRequestLease(conn net.Conn, payload []byte, peer *protocol.PeerCredentials) {
	var req protocol.LeaseRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid lease request payload")
		return
	}
	resp, err := s.lm.RequestLease(&req, peer)
	if err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func (s *DaemonServer) handleRevokeLease(conn net.Conn, payload []byte, peer *protocol.PeerCredentials) {
	var req protocol.RevokeRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid revoke request payload")
		return
	}
	resp, err := s.lm.RevokeLease(&req, peer)
	if err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func (s *DaemonServer) authorizeSessionCreation(peer *protocol.PeerCredentials, stepUpToken string, allowedSecrets []string) error {
	if peer == nil || peer.PID <= 0 {
		return errors.New("peer credentials required to create session")
	}

	if strings.TrimSpace(stepUpToken) != "" {
		pubKey := s.StepUpPublicKey
		if pubKey == nil {
			var err error
			pubKey, err = stepup.GetAttestationPublicKey()
			if err != nil {
				return fmt.Errorf("failed to load step-up attestation public key: %w", err)
			}
		}
		tok, err := stepup.Verify(stepUpToken, pubKey)
		if err != nil {
			return fmt.Errorf("invalid step_up_token: %w", err)
		}
		jti := tok.Claims.TokenID
		if jti == "" {
			return errors.New("step_up_token missing jti claim")
		}

		nowUnix := time.Now().Unix()
		s.mu.Lock()
		if s.usedStepUpJTIs == nil {
			s.usedStepUpJTIs = make(map[string]int64)
		}
		for k, exp := range s.usedStepUpJTIs {
			if nowUnix > exp {
				delete(s.usedStepUpJTIs, k)
			}
		}
		if _, replay := s.usedStepUpJTIs[jti]; replay {
			s.mu.Unlock()
			return errors.New("step_up_token replay detected")
		}
		s.usedStepUpJTIs[jti] = tok.Claims.ExpiresAt
		s.mu.Unlock()
		return nil
	}

	if s.SessionAuthorizer != nil {
		return s.SessionAuthorizer(peer, allowedSecrets)
	}

	return errors.New("unauthorized: create_session requires step_up_token or interactive biometric authorization")
}

func (s *DaemonServer) handleCreateSession(conn net.Conn, payload []byte, peer *protocol.PeerCredentials) {
	var req struct {
		PGID           int           `json:"pgid"`
		TTL            time.Duration `json:"ttl"`
		AllowedSecrets []string      `json:"allowed_secrets"`
		StepUpToken    string        `json:"step_up_token,omitempty"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid session create payload")
		return
	}
	if err := s.authorizeSessionCreation(peer, req.StepUpToken, req.AllowedSecrets); err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	pgid := req.PGID
	if pgid <= 0 && peer != nil {
		pgid = peer.PID
	}
	ticket, err := s.lm.CreateSession(pgid, req.TTL, req.AllowedSecrets)
	if err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(ticket)
}

func (s *DaemonServer) handleRevokeSession(conn net.Conn, payload []byte) {
	var req struct {
		TicketID string `json:"ticket_id"`
	}
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid session revoke payload")
		return
	}
	_ = s.lm.RevokeSession(req.TicketID)
	_ = json.NewEncoder(conn).Encode(map[string]bool{"success": true})
}

func (s *DaemonServer) handleListLeases(conn net.Conn) {
	leases := []*ActiveLease{}
	if s.lm != nil {
		leases = s.lm.ListLeases()
	}
	_ = json.NewEncoder(conn).Encode(map[string]any{
		"status": "OK",
		"leases": leases,
	})
}

func (s *DaemonServer) handleSignDSSE(conn net.Conn, payload []byte, peer *protocol.PeerCredentials) {
	if s.lm == nil {
		writeJSONError(conn, "lease manager is not initialized")
		return
	}
	var req protocol.SignDSSERequest
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid sign_dsse request payload")
		return
	}
	resp, err := s.lm.SignDSSE(&req, peer)
	if err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func (s *DaemonServer) handleGetSessionPubKey(conn net.Conn, payload []byte, peer *protocol.PeerCredentials) {
	if s.lm == nil {
		writeJSONError(conn, "lease manager is not initialized")
		return
	}
	var req protocol.GetSessionPubKeyRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid get_session_pubkey request payload")
		return
	}
	resp, err := s.lm.GetSessionPubKey(&req, peer)
	if err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func (s *DaemonServer) handleMintOpaqueLease(conn net.Conn, payload []byte, peer *protocol.PeerCredentials) {
	if s.lm == nil {
		writeJSONError(conn, "lease manager is not initialized")
		return
	}
	var req protocol.MintOpaqueLeaseRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid mint_opaque_lease request payload")
		return
	}
	resp, err := s.lm.MintOpaqueLease(&req, peer)
	if err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func (s *DaemonServer) handleRedeemOpaqueLease(conn net.Conn, payload []byte, peer *protocol.PeerCredentials) {
	if s.lm == nil {
		writeJSONError(conn, "lease manager is not initialized")
		return
	}
	var req protocol.RedeemOpaqueLeaseRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		writeJSONError(conn, "invalid redeem_opaque_lease request payload")
		return
	}
	resp, err := s.lm.RedeemOpaqueLease(&req, peer)
	if err != nil {
		writeJSONError(conn, err.Error())
		return
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func writeJSONError(conn net.Conn, msg string) {
	_ = json.NewEncoder(conn).Encode(map[string]any{
		"status": protocol.StatusDenied,
		"error":  msg,
	})
}

// Close gracefully stops the listener, active IPC connections, and lease manager.
func (s *DaemonServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.listener
	s.listener = nil
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.activeConns = nil
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}

	if s.lm != nil {
		_ = s.lm.Close()
	}
	return err
}
