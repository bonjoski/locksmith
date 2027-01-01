package spiffe

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/kit/redact"
	"github.com/bonjoski/locksmith/v2/pkg/ca"
	"golang.org/x/time/rate"
)

type contextKey string

const (
	identityContextKey    contextKey = "caller_identity"
	attestErrContextKey   contextKey = "attest_error"
	tcpBridgeContextKey   contextKey = "tcp_bridge"
	transportContextKey   contextKey = "transport"
	bridgeDomainSeparator            = "locksmith-spiffe-bridge-v1:cid:"

	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 10 * time.Second
	defaultWriteTimeout      = 10 * time.Second
	defaultIdleTimeout       = 60 * time.Second
	maxRateLimiterBuckets    = 4096
)

type rateLimitKey struct {
	Transport string
	UID       uint32
	CID       uint32
}

// BridgeTokenDeriver computes and verifies domain-separated CID bridge tokens.
type BridgeTokenDeriver struct {
	masterKey redact.Secret[[]byte]
}

// NewBridgeTokenDeriver creates a deriver with a defensive copy of the master key.
// The masterKey must be at least 32 bytes to ensure cryptographic security.
func NewBridgeTokenDeriver(masterKey []byte) (*BridgeTokenDeriver, error) {
	if len(masterKey) < 32 {
		return nil, fmt.Errorf("master key must be at least 32 bytes (got %d)", len(masterKey))
	}
	keyCopy := make([]byte, len(masterKey))
	copy(keyCopy, masterKey)
	return &BridgeTokenDeriver{masterKey: redact.NewSecret(keyCopy)}, nil
}

// DeriveToken calculates the authoritative HMAC-SHA512 token for a given microVM CID.
func (d *BridgeTokenDeriver) DeriveToken(cid uint32) string {
	if d == nil || d.masterKey.IsEmpty() {
		return ""
	}
	h := hmac.New(sha512.New, d.masterKey.Reveal())
	h.Write([]byte(bridgeDomainSeparator + strconv.FormatUint(uint64(cid), 10)))
	return hex.EncodeToString(h.Sum(nil))
}

// VerifyToken verifies whether candidateToken matches cid in constant time.
func (d *BridgeTokenDeriver) VerifyToken(cid uint32, candidateToken string) bool {
	if d == nil || d.masterKey.IsEmpty() || candidateToken == "" {
		return false
	}
	expected := d.DeriveToken(cid)
	return subtle.ConstantTimeCompare([]byte(candidateToken), []byte(expected)) == 1
}

// ServerConfig configures the SPIFFE Workload API listener.
type ServerConfig struct {
	SocketPath             string
	VsockPort              uint32
	BridgeToken            string
	BridgeKey              []byte // 32-byte master HMAC key for per-CID token derivation
	AllowSharedBridgeToken bool   // Permit static BridgeToken across multiple CIDs
	TrustDomain            string
	Policy                 *Policy
	Attestor               WorkloadAttestor
	CA                     *ca.CA
	RateLimit              rate.Limit // requests per second per UID
	BurstLimit             int
}

// LogValue implements slog.LogValuer, redacting BridgeToken and BridgeKey.
func (c ServerConfig) LogValue() slog.Value {
	tok := "[EMPTY]"
	if c.BridgeToken != "" {
		tok = "[REDACTED]"
	}
	key := "[EMPTY]"
	if len(c.BridgeKey) > 0 {
		key = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("socket_path", c.SocketPath),
		slog.Uint64("vsock_port", uint64(c.VsockPort)),
		slog.String("bridge_token", tok),
		slog.String("bridge_key", key),
		slog.String("trust_domain", c.TrustDomain),
	)
}

// String implements fmt.Stringer, redacting BridgeToken and BridgeKey.
func (c ServerConfig) String() string {
	tok := "[EMPTY]"
	if c.BridgeToken != "" {
		tok = "[REDACTED]"
	}
	key := "[EMPTY]"
	if len(c.BridgeKey) > 0 {
		key = "[REDACTED]"
	}
	return fmt.Sprintf("ServerConfig{SocketPath:%q, VsockPort:%d, BridgeToken:%s, BridgeKey:%s, TrustDomain:%q}", c.SocketPath, c.VsockPort, tok, key, c.TrustDomain)
}

// GoString implements fmt.GoStringer, redacting BridgeToken and BridgeKey.
func (c ServerConfig) GoString() string {
	return c.String()
}

// WorkloadServer serves the SPIFFE Workload API over a Unix Domain Socket and optional vsock bridge.
type WorkloadServer struct {
	cfg           ServerConfig
	deriver       *BridgeTokenDeriver
	mu            sync.Mutex
	stopped       bool
	listener      net.Listener
	vsockListener net.Listener
	httpServer    *http.Server
	vsockServer   *http.Server
	rateMu        sync.Mutex
	rateLimiters  map[rateLimitKey]*rate.Limiter
}

func applyDefaultSocketPath(cfg *ServerConfig) error {
	if cfg.SocketPath != "" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("failed to determine user home directory: %w", err)
	}
	cfg.SocketPath = filepath.Join(home, ".locksmith", "spiffe", "workload.sock")
	return nil
}

func applyDefaultLimitsAndKeys(cfg *ServerConfig) {
	if cfg.RateLimit <= 0 {
		cfg.RateLimit = rate.Limit(10) // 10 requests per second
	}
	if cfg.BurstLimit <= 0 {
		cfg.BurstLimit = 20
	}
	if cfg.VsockPort > 0 && len(cfg.BridgeKey) == 0 && cfg.BridgeToken == "" {
		keyBytes := make([]byte, 32)
		if _, err := rand.Read(keyBytes); err == nil {
			cfg.BridgeKey = keyBytes
		}
	}
}

func applyDefaultServerConfig(cfg *ServerConfig) error {
	if cfg.CA == nil {
		return errors.New("root CA is required for SPIFFE Workload Server")
	}
	if err := applyDefaultSocketPath(cfg); err != nil {
		return err
	}
	if cfg.Attestor == nil {
		cfg.Attestor = NewAttestor()
	}
	if cfg.Policy == nil {
		cfg.Policy = NewDefaultPolicy(cfg.TrustDomain)
	}
	applyDefaultLimitsAndKeys(cfg)
	return nil
}

func parseVsockAddr(addr net.Addr) (uint32, error) {
	if addr == nil {
		return 0, errors.New("missing vsock peer address")
	}
	addrStr := strings.TrimSpace(addr.String())
	clean := addrStr
	if strings.HasPrefix(clean, "vsock://") {
		clean = strings.TrimPrefix(clean, "vsock://")
	} else if strings.HasPrefix(clean, "vsock:") {
		clean = strings.TrimPrefix(clean, "vsock:")
	}
	clean = strings.Trim(clean, "<> ")
	if strings.HasPrefix(clean, "vm(") {
		if idx := strings.Index(clean, ")"); idx != -1 {
			clean = clean[3:idx] + clean[idx+1:]
		}
	}
	parts := strings.Split(clean, ":")
	if len(parts) >= 1 {
		cidPart := strings.TrimSpace(parts[0])
		if parsed, err := strconv.ParseUint(cidPart, 10, 32); err == nil && parsed >= 3 {
			return uint32(parsed), nil
		}
	}
	return 0, fmt.Errorf("unable to determine peer CID from vsock address %q", addrStr)
}

func (ws *WorkloadServer) connContext(ctx context.Context, c net.Conn) context.Context {
	if c.RemoteAddr() != nil {
		switch c.RemoteAddr().Network() {
		case "tcp":
			ctx = context.WithValue(ctx, transportContextKey, "tcp_bridge")
			return context.WithValue(ctx, tcpBridgeContextKey, true)
		case "vsock":
			ctx = context.WithValue(ctx, transportContextKey, "vsock")
			cid, err := parseVsockAddr(c.RemoteAddr())
			if err != nil {
				return context.WithValue(ctx, attestErrContextKey, fmt.Errorf("%w: %v", ErrAttestationFailed, err))
			}
			identity := &CallerIdentity{
				VsockCID:  cid,
				Comm:      "vsock-vm",
				StartTime: time.Now(),
			}
			return context.WithValue(ctx, identityContextKey, identity)
		}
	}
	ctx = context.WithValue(ctx, transportContextKey, "uds")
	identity, err := ws.cfg.Attestor.AttestPeer(c)
	if err != nil {
		return context.WithValue(ctx, attestErrContextKey, err)
	}
	return context.WithValue(ctx, identityContextKey, identity)
}

// NewWorkloadServer creates a new WorkloadServer instance.
func NewWorkloadServer(cfg ServerConfig) (*WorkloadServer, error) {
	if err := applyDefaultServerConfig(&cfg); err != nil {
		return nil, err
	}

	ws := &WorkloadServer{
		cfg:          cfg,
		rateLimiters: make(map[rateLimitKey]*rate.Limiter),
	}
	if len(cfg.BridgeKey) > 0 {
		deriver, err := NewBridgeTokenDeriver(cfg.BridgeKey)
		if err != nil {
			return nil, fmt.Errorf("invalid BridgeKey: %w", err)
		}
		ws.deriver = deriver
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", ws.handleHealth)
	mux.HandleFunc("/v1/bundle", ws.handleBundle)
	mux.HandleFunc("/v1/svid", ws.handleSVID)

	ws.httpServer = &http.Server{
		Handler:           mux,
		ConnContext:       ws.connContext,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       defaultReadTimeout,
		WriteTimeout:      defaultWriteTimeout,
		IdleTimeout:       defaultIdleTimeout,
	}

	return ws, nil
}

// BridgeKey returns a copy of the active master HMAC key for CID token derivation.
func (ws *WorkloadServer) BridgeKey() []byte {
	if len(ws.cfg.BridgeKey) == 0 {
		return nil
	}
	keyCopy := make([]byte, len(ws.cfg.BridgeKey))
	copy(keyCopy, ws.cfg.BridgeKey)
	return keyCopy
}

// DeriveBridgeToken returns the authoritative token for cid.
func (ws *WorkloadServer) DeriveBridgeToken(cid uint32) string {
	if ws.deriver != nil {
		return ws.deriver.DeriveToken(cid)
	}
	return ws.cfg.BridgeToken
}

// BridgeToken returns the active authentication token for loopback TCP bridge requests.
func (ws *WorkloadServer) BridgeToken() string {
	if ws.deriver != nil && len(ws.cfg.Policy.AllowedCIDs) > 0 {
		return ws.deriver.DeriveToken(ws.cfg.Policy.AllowedCIDs[0])
	}
	return ws.cfg.BridgeToken
}

func (ws *WorkloadServer) resolveRateLimitKey(r *http.Request, identity *CallerIdentity) rateLimitKey {
	transport := "uds"
	if t, ok := r.Context().Value(transportContextKey).(string); ok && t != "" {
		transport = t
	} else if isBridge, _ := r.Context().Value(tcpBridgeContextKey).(bool); isBridge {
		transport = "tcp_bridge"
	} else if identity != nil && identity.VsockCID > 0 {
		transport = "vsock"
	}

	var uid, cid uint32
	if identity != nil {
		uid = identity.UID
		cid = identity.VsockCID
	}
	return rateLimitKey{
		Transport: transport,
		UID:       uid,
		CID:       cid,
	}
}

func (ws *WorkloadServer) checkRateLimit(key rateLimitKey) bool {
	ws.rateMu.Lock()
	defer ws.rateMu.Unlock()

	limiter, exists := ws.rateLimiters[key]
	if !exists {
		if len(ws.rateLimiters) >= maxRateLimiterBuckets {
			for k := range ws.rateLimiters {
				delete(ws.rateLimiters, k)
				break
			}
		}
		limiter = rate.NewLimiter(ws.cfg.RateLimit, ws.cfg.BurstLimit)
		ws.rateLimiters[key] = limiter
	}
	return limiter.Allow()
}

func (ws *WorkloadServer) verifyBridgeTokenForCID(cid uint32, token string) bool {
	if token == "" {
		return false
	}
	if ws.deriver != nil && ws.deriver.VerifyToken(cid, token) {
		return true
	}
	if ws.cfg.BridgeToken != "" {
		if subtle.ConstantTimeCompare([]byte(token), []byte(ws.cfg.BridgeToken)) == 1 {
			if len(ws.cfg.Policy.AllowedCIDs) <= 1 || ws.cfg.AllowSharedBridgeToken {
				return true
			}
		}
	}
	return false
}

func (ws *WorkloadServer) resolveBridgeCID(r *http.Request) (uint32, error) {
	cidHeader := r.Header.Get("X-Locksmith-CID")
	if cidHeader != "" {
		parsed, err := strconv.ParseUint(cidHeader, 10, 32)
		if err != nil || parsed == 0 {
			return 0, fmt.Errorf("%w: invalid X-Locksmith-CID %q", ErrUnauthorizedWorkload, cidHeader)
		}
		return uint32(parsed), nil
	}
	if len(ws.cfg.Policy.AllowedCIDs) == 1 {
		return ws.cfg.Policy.AllowedCIDs[0], nil
	}
	return 0, fmt.Errorf("%w: ambiguous microVM identity: X-Locksmith-CID is required when multiple CIDs are configured", ErrUnauthorizedWorkload)
}

func (ws *WorkloadServer) getTCPBridgeIdentity(r *http.Request) (*CallerIdentity, error) {
	token := r.Header.Get("X-Locksmith-Bridge-Token")
	if token == "" {
		return nil, fmt.Errorf("%w: missing X-Locksmith-Bridge-Token header", ErrUnauthorizedWorkload)
	}

	cid, err := ws.resolveBridgeCID(r)
	if err != nil {
		return nil, err
	}

	if !ws.cfg.Policy.isCIDAllowed(cid) {
		return nil, fmt.Errorf("%w: microVM CID %d not permitted by policy", ErrUnauthorizedWorkload, cid)
	}

	if !ws.verifyBridgeTokenForCID(cid, token) {
		return nil, fmt.Errorf("%w: invalid or unauthorized bridge token for microVM CID %d", ErrUnauthorizedWorkload, cid)
	}

	return &CallerIdentity{
		VsockCID:  cid,
		Comm:      "aegisbox-vm",
		StartTime: time.Now(),
	}, nil
}

func (ws *WorkloadServer) getIdentity(r *http.Request) (*CallerIdentity, error) {
	if isTCPBridge, _ := r.Context().Value(tcpBridgeContextKey).(bool); isTCPBridge {
		return ws.getTCPBridgeIdentity(r)
	}
	if errVal := r.Context().Value(attestErrContextKey); errVal != nil {
		if err, ok := errVal.(error); ok {
			return nil, err
		}
		return nil, ErrAttestationFailed
	}
	idVal := r.Context().Value(identityContextKey)
	if idVal == nil {
		return nil, ErrAttestationFailed
	}
	identity, ok := idVal.(*CallerIdentity)
	if !ok {
		return nil, ErrAttestationFailed
	}
	return identity, nil
}

func (ws *WorkloadServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	payload, err := json.Marshal(map[string]string{"status": "ok"})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(payload); err != nil {
		return
	}
}

func (ws *WorkloadServer) handleBundle(w http.ResponseWriter, r *http.Request) {
	identity, err := ws.getIdentity(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	if !ws.checkRateLimit(ws.resolveRateLimitKey(r, identity)) {
		http.Error(w, ErrRateLimitExceeded.Error(), http.StatusTooManyRequests)
		return
	}

	resp := BundleResponse{
		TrustDomain: ws.cfg.Policy.TrustDomain,
		CAPEM:       string(ws.cfg.CA.CertPEM),
	}
	if len(ws.cfg.CA.PQCCertPEM) > 0 {
		resp.PQCCAPEM = string(ws.cfg.CA.PQCCertPEM)
	}

	payload, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(payload); err != nil {
		return
	}
}

func (ws *WorkloadServer) parseSVIDTTL(r *http.Request) time.Duration {
	ttlStr := r.URL.Query().Get("ttl")
	if ttlStr == "" {
		return ca.DefaultSVIDTTL
	}
	d, err := time.ParseDuration(ttlStr)
	if err != nil || d <= 0 {
		return ca.DefaultSVIDTTL
	}
	return d
}

func (ws *WorkloadServer) handleSVID(w http.ResponseWriter, r *http.Request) {
	identity, err := ws.getIdentity(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	if !ws.checkRateLimit(ws.resolveRateLimitKey(r, identity)) {
		http.Error(w, ErrRateLimitExceeded.Error(), http.StatusTooManyRequests)
		return
	}

	reqSPIFFE := r.URL.Query().Get("spiffe_id")
	spiffeID, err := ws.cfg.Policy.ResolveSPIFFEID(identity, reqSPIFFE)
	if err != nil {
		http.Error(w, fmt.Sprintf("unauthorized: %v", err), http.StatusForbidden)
		return
	}

	ttl := ws.parseSVIDTTL(r)
	profile := &ca.SVIDProfile{
		SPIFFEID: spiffeID,
		TTL:      ttl,
	}

	bundle, err := ws.cfg.CA.IssueDualSVID(profile)
	if err != nil {
		http.Error(w, fmt.Sprintf("failed to mint SVID: %v", err), http.StatusInternalServerError)
		return
	}

	// Zeroize both classical and PQC private keys in memory once served
	defer ca.ZeroBytes(bundle.KeyPEM)
	defer ca.ZeroBytes(bundle.PQCKeyPEM)

	fp := fmt.Sprintf("%x", sha512.Sum512(bundle.CertPEM))
	resp := SVIDResponse{
		SPIFFEID:    spiffeID.String(),
		CertPEM:     string(bundle.CertPEM),
		KeyPEM:      string(bundle.KeyPEM),
		ChainPEM:    string(bundle.DualCertPEM),
		ExpiresAt:   time.Now().Add(ttl),
		Fingerprint: fp,
	}

	payload, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer ca.ZeroBytes(payload)

	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write(payload); err != nil {
		return
	}
}

// Start binds the Unix Domain Socket and begins serving requests.
func (ws *WorkloadServer) Start() error {
	socketDir := filepath.Dir(ws.cfg.SocketPath)
	if err := os.MkdirAll(socketDir, 0700); err != nil {
		return fmt.Errorf("failed to create socket directory %s: %w", socketDir, err)
	}

	// Clean up stale socket file if it exists
	if err := os.Remove(ws.cfg.SocketPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to remove stale socket %s: %w", ws.cfg.SocketPath, err)
	}

	ws.mu.Lock()
	if ws.stopped {
		ws.mu.Unlock()
		return http.ErrServerClosed
	}
	ws.mu.Unlock()

	l, err := net.Listen("unix", ws.cfg.SocketPath)
	if err != nil {
		return fmt.Errorf("failed to listen on socket %s: %w", ws.cfg.SocketPath, err)
	}

	// Restrict permissions to user-owned 0600 (or 0660)
	if err := os.Chmod(ws.cfg.SocketPath, 0600); err != nil {
		if closeErr := l.Close(); closeErr != nil {
			return fmt.Errorf("failed to set socket permissions %s: %w (close error: %v)", ws.cfg.SocketPath, err, closeErr)
		}
		return fmt.Errorf("failed to set socket permissions %s: %w", ws.cfg.SocketPath, err)
	}

	ws.mu.Lock()
	if ws.stopped {
		ws.mu.Unlock()
		_ = l.Close()
		return http.ErrServerClosed
	}
	ws.listener = l
	ws.mu.Unlock()

	if ws.cfg.VsockPort > 0 {
		vl, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ws.cfg.VsockPort))
		if err != nil {
			if closeErr := l.Close(); closeErr != nil {
				return fmt.Errorf("failed to listen on vsock bridge port %d: %w (close error: %v)", ws.cfg.VsockPort, err, closeErr)
			}
			return fmt.Errorf("failed to listen on vsock bridge port %d: %w", ws.cfg.VsockPort, err)
		}
		ws.mu.Lock()
		if ws.stopped {
			ws.mu.Unlock()
			_ = vl.Close()
			_ = l.Close()
			return http.ErrServerClosed
		}
		ws.vsockListener = vl
		vsockSrv := &http.Server{
			Handler:           ws.httpServer.Handler,
			ConnContext:       ws.httpServer.ConnContext,
			ReadHeaderTimeout: defaultReadHeaderTimeout,
			ReadTimeout:       defaultReadTimeout,
			WriteTimeout:      defaultWriteTimeout,
			IdleTimeout:       defaultIdleTimeout,
		}
		ws.vsockServer = vsockSrv
		ws.mu.Unlock()
		go func() {
			if serveErr := vsockSrv.Serve(vl); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				slog.Warn("vsock bridge server exited", "error", serveErr)
			}
		}()
	}

	return ws.httpServer.Serve(l)
}

func shutdownServer(ctx context.Context, s *http.Server) error {
	if s == nil {
		return nil
	}
	return s.Shutdown(ctx)
}

func closeListener(l net.Listener) error {
	if l == nil {
		return nil
	}
	err := l.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Stop shuts down the server gracefully and removes the socket file.
func (ws *WorkloadServer) Stop(ctx context.Context) error {
	ws.mu.Lock()
	ws.stopped = true
	vsockSrv := ws.vsockServer
	httpSrv := ws.httpServer
	vsockLis := ws.vsockListener
	lis := ws.listener
	ws.mu.Unlock()

	var firstErr error
	record := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	record(shutdownServer(ctx, vsockSrv))
	record(shutdownServer(ctx, httpSrv))
	record(closeListener(vsockLis))
	record(closeListener(lis))

	if rmErr := os.Remove(ws.cfg.SocketPath); rmErr != nil && !os.IsNotExist(rmErr) {
		record(rmErr)
	}
	return firstErr
}

// SocketPath returns the configured socket filesystem path.
func (ws *WorkloadServer) SocketPath() string {
	return ws.cfg.SocketPath
}

// VsockPort returns the configured vsock bridge port.
func (ws *WorkloadServer) VsockPort() uint32 {
	return ws.cfg.VsockPort
}
