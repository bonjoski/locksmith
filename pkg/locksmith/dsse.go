package locksmith

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/protocol"
)

const maxTrackedSessionKeys = 1024

type sessionLeafKey struct {
	pub       *mldsa.PublicKey
	priv      *mldsa.PrivateKey
	createdAt time.Time
}

// SignDSSE signs DSSE PAE bytes using an amortized per-session FIPS 204 ML-DSA-87 leaf key
// held strictly in daemon memory (zero extra Touch ID prompts across N=8 concurrent requests).
func (lm *LeaseManager) SignDSSE(req *protocol.SignDSSERequest, peer *protocol.PeerCredentials) (*protocol.SignDSSEResponse, error) {
	pae, err := req.Validate()
	if err != nil {
		return &protocol.SignDSSEResponse{
			Status: protocol.StatusDenied,
			Error:  err.Error(),
		}, nil
	}
	if err := lm.validateDSSEPeer(peer); err != nil {
		return &protocol.SignDSSEResponse{
			Status: protocol.StatusDenied,
			Error:  err.Error(),
		}, nil
	}

	// Fast path: RLock lookup & sign without contending across N=8 concurrent signers.
	lm.mu.RLock()
	if lm.closed {
		lm.mu.RUnlock()
		return &protocol.SignDSSEResponse{
			Status: protocol.StatusDenied,
			Error:  "lease manager is shutting down",
		}, nil
	}
	if key, ok := lm.sessionKeys[req.SessionID]; ok && key != nil && key.priv != nil && key.pub != nil {
		sig, signErr := key.priv.Sign(nil, pae, nil)
		if signErr != nil {
			lm.mu.RUnlock()
			return &protocol.SignDSSEResponse{
				Status: protocol.StatusDenied,
				Error:  fmt.Sprintf("ML-DSA-87 signing failed: %v", signErr),
			}, nil
		}
		pubB64 := base64.StdEncoding.EncodeToString(key.pub.Bytes())
		lm.mu.RUnlock()
		return &protocol.SignDSSEResponse{
			Status:    protocol.StatusGranted,
			KeyID:     protocol.SessionKeyID(req.SessionID),
			SigB64:    base64.StdEncoding.EncodeToString(sig),
			PubKeyB64: pubB64,
		}, nil
	}
	lm.mu.RUnlock()

	// Slow path: double-checked key creation under write lock so N=8 concurrent calls
	// for a brand-new session_id mint exactly one ML-DSA-87 leaf key.
	lm.mu.Lock()
	defer lm.mu.Unlock()

	if lm.closed {
		return &protocol.SignDSSEResponse{
			Status: protocol.StatusDenied,
			Error:  "lease manager is shutting down",
		}, nil
	}
	key, err := lm.getOrCreateSessionKeyLocked(req.SessionID)
	if err != nil {
		return &protocol.SignDSSEResponse{
			Status: protocol.StatusDenied,
			Error:  err.Error(),
		}, nil
	}
	sig, err := key.priv.Sign(nil, pae, nil)
	if err != nil {
		return &protocol.SignDSSEResponse{
			Status: protocol.StatusDenied,
			Error:  fmt.Sprintf("ML-DSA-87 signing failed: %v", err),
		}, nil
	}
	return &protocol.SignDSSEResponse{
		Status:    protocol.StatusGranted,
		KeyID:     protocol.SessionKeyID(req.SessionID),
		SigB64:    base64.StdEncoding.EncodeToString(sig),
		PubKeyB64: base64.StdEncoding.EncodeToString(key.pub.Bytes()),
	}, nil
}

// GetSessionPubKey returns the SPIFFE key ID and base64-encoded ML-DSA-87 public key
// for a session's amortized leaf key, creating the leaf key lazily if needed.
func (lm *LeaseManager) GetSessionPubKey(req *protocol.GetSessionPubKeyRequest, peer *protocol.PeerCredentials) (*protocol.GetSessionPubKeyResponse, error) {
	if err := req.Validate(); err != nil {
		return &protocol.GetSessionPubKeyResponse{
			Status: protocol.StatusDenied,
			Error:  err.Error(),
		}, nil
	}
	if err := lm.validateDSSEPeer(peer); err != nil {
		return &protocol.GetSessionPubKeyResponse{
			Status: protocol.StatusDenied,
			Error:  err.Error(),
		}, nil
	}

	lm.mu.RLock()
	if lm.closed {
		lm.mu.RUnlock()
		return &protocol.GetSessionPubKeyResponse{
			Status: protocol.StatusDenied,
			Error:  "lease manager is shutting down",
		}, nil
	}
	if key, ok := lm.sessionKeys[req.SessionID]; ok && key != nil && key.pub != nil {
		pubB64 := base64.StdEncoding.EncodeToString(key.pub.Bytes())
		lm.mu.RUnlock()
		return &protocol.GetSessionPubKeyResponse{
			Status:    protocol.StatusGranted,
			KeyID:     protocol.SessionKeyID(req.SessionID),
			PubKeyB64: pubB64,
		}, nil
	}
	lm.mu.RUnlock()

	lm.mu.Lock()
	defer lm.mu.Unlock()

	if lm.closed {
		return &protocol.GetSessionPubKeyResponse{
			Status: protocol.StatusDenied,
			Error:  "lease manager is shutting down",
		}, nil
	}
	key, err := lm.getOrCreateSessionKeyLocked(req.SessionID)
	if err != nil {
		return &protocol.GetSessionPubKeyResponse{
			Status: protocol.StatusDenied,
			Error:  err.Error(),
		}, nil
	}
	return &protocol.GetSessionPubKeyResponse{
		Status:    protocol.StatusGranted,
		KeyID:     protocol.SessionKeyID(req.SessionID),
		PubKeyB64: base64.StdEncoding.EncodeToString(key.pub.Bytes()),
	}, nil
}

func (lm *LeaseManager) validateDSSEPeer(peer *protocol.PeerCredentials) error {
	if peer == nil {
		return errors.New("peer credentials required")
	}
	if peer.PID <= 0 {
		return errors.New("kernel peer PID required")
	}
	return CheckBinaryAccessForExecutable(peer.ExePath, peer.ExeHash, lm.opts.AllowBinaries, lm.opts.DenyBinaries)
}

func (lm *LeaseManager) getOrCreateSessionKeyLocked(sessionID string) (*sessionLeafKey, error) {
	if lm.sessionKeys == nil {
		lm.sessionKeys = make(map[string]*sessionLeafKey)
	}
	if existing, ok := lm.sessionKeys[sessionID]; ok && existing != nil {
		return existing, nil
	}
	if len(lm.sessionKeys) >= maxTrackedSessionKeys {
		lm.evictOldestSessionKeyLocked()
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("failed to generate session ML-DSA-87 leaf key: %w", err)
	}
	leaf := &sessionLeafKey{
		pub:       priv.PublicKey(),
		priv:      priv,
		createdAt: time.Now(),
	}
	lm.sessionKeys[sessionID] = leaf
	return leaf, nil
}

func (lm *LeaseManager) evictOldestSessionKeyLocked() {
	var oldestID string
	var oldestTime time.Time
	for id, k := range lm.sessionKeys {
		if oldestID == "" || k.createdAt.Before(oldestTime) {
			oldestID = id
			oldestTime = k.createdAt
		}
	}
	if oldestID != "" {
		if old := lm.sessionKeys[oldestID]; old != nil {
			old.priv = nil
			old.pub = nil
		}
		delete(lm.sessionKeys, oldestID)
	}
}
