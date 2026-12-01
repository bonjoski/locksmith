// Package protocol defines the shared wire format and security contracts
// for the Ephemeral Token Exchange (ETX) and Agentic Security Fabric.
package protocol

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/slice"
)

// Current ETX Protocol Version
const ProtocolVersion = "1.0"

// LeaseStatus represents the outcome of an ephemeral lease request.
type LeaseStatus string

const (
	StatusGranted           LeaseStatus = "GRANTED"
	StatusDenied            LeaseStatus = "DENIED"
	StatusChallengeRequired LeaseStatus = "CHALLENGE_REQUIRED"
	StatusRevoked           LeaseStatus = "REVOKED"
	StatusExpired           LeaseStatus = "EXPIRED"
)

// Action represents an ETX IPC action over the local socket.
type Action string

const (
	ActionRequestLease      Action = "request_lease"
	ActionRevokeLease       Action = "revoke_lease"
	ActionCreateSession     Action = "create_session"
	ActionRevokeSession     Action = "revoke_session"
	ActionListLeases        Action = "list_leases"
	ActionPing              Action = "ping"
	ActionStatus            Action = "status"
	ActionRevokeAll         Action = "revoke_all"
	ActionShutdown          Action = "shutdown"
	ActionSignDSSE          Action = "sign_dsse"
	ActionGetSessionPubKey  Action = "get_session_pubkey"
	ActionMintOpaqueLease   Action = "mint_opaque_lease"
	ActionRedeemOpaqueLease Action = "redeem_opaque_lease"
)

var (
	sessionIDPattern     = regexp.MustCompile(`^sess_[0-9A-Za-z_-]{4,64}$`)
	opaqueLeaseIDPattern = regexp.MustCompile(`^lease_[0-9A-Za-z_-]{8,128}$`)
)

// ValidateSessionID enforces the canonical session identifier format (^sess_[0-9A-Za-z_-]{4,64}$).
func ValidateSessionID(sessionID string) error {
	if !sessionIDPattern.MatchString(sessionID) {
		return fmt.Errorf("etx: invalid session_id %q (must match ^sess_[0-9A-Za-z_-]{4,64}$)", sessionID)
	}
	return nil
}

// ValidateOpaqueLeaseID enforces the canonical opaque lease handle format (^lease_[0-9A-Za-z_-]{8,128}$).
func ValidateOpaqueLeaseID(leaseID string) error {
	if !opaqueLeaseIDPattern.MatchString(leaseID) {
		return fmt.Errorf("etx: invalid lease_id %q (must match ^lease_[0-9A-Za-z_-]{8,128}$)", leaseID)
	}
	return nil
}

// LeaseRequest represents an inquiry from Airlock/Agent runner to Locksmith.
type LeaseRequest struct {
	Version          string        `json:"version"`
	Action           Action        `json:"action"`
	ClientPID        int           `json:"client_pid"`
	ProcessStartTime int64         `json:"process_start_time"`
	ClientBinaryHash string        `json:"client_binary_hash"`
	SecretName       string        `json:"secret_name"`
	LeaseTTL         time.Duration `json:"lease_ttl"`
	MaxUses          int           `json:"max_uses"`
	SessionTicket    string        `json:"session_ticket,omitempty"`
	TargetCommand    string        `json:"target_command,omitempty"`
	SpiffeID         string        `json:"spiffe_id,omitempty"`
	SpiffeSVID       string        `json:"spiffe_svid,omitempty"`
}

// ValidateSpiffeID validates standard SPIFFE workload identity URI format.
// Spec: spiffe://<trust-domain>/<workload-path>
func ValidateSpiffeID(spiffeID string) error {
	if strings.TrimSpace(spiffeID) == "" {
		return errors.New("spiffe ID cannot be empty")
	}
	u, err := url.Parse(spiffeID)
	if err != nil {
		return fmt.Errorf("malformed spiffe URI: %w", err)
	}
	if u.Scheme != "spiffe" {
		return fmt.Errorf("invalid scheme %q, expected 'spiffe'", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("spiffe ID trust domain cannot be empty")
	}
	if u.User != nil {
		return errors.New("spiffe ID cannot contain userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return errors.New("spiffe ID cannot contain query params or fragments")
	}
	if u.Path == "" || u.Path == "/" {
		return errors.New("spiffe ID workload path cannot be empty")
	}
	if strings.Contains(u.Path, "/../") || strings.HasSuffix(u.Path, "/..") {
		return errors.New("spiffe ID path cannot contain path traversal segments")
	}
	return nil
}

func (r *LeaseRequest) validateSpiffeFields() error {
	if err := ValidateSpiffeID(r.SpiffeID); err != nil {
		return fmt.Errorf("etx: invalid spiffe_id: %w", err)
	}
	if r.ClientPID < 0 || r.ProcessStartTime < 0 {
		return errors.New("etx: client_pid and process_start_time cannot be negative")
	}
	if r.ClientPID > 0 && r.ProcessStartTime <= 0 {
		return errors.New("etx: process_start_time must be positive when client_pid is specified")
	}
	if r.ClientPID == 0 && r.ProcessStartTime > 0 {
		return errors.New("etx: client_pid must be positive when process_start_time is specified")
	}
	return nil
}

func (r *LeaseRequest) validatePIDFields() error {
	if r.SpiffeSVID != "" {
		return errors.New("etx: spiffe_svid requires spiffe_id")
	}
	if r.ClientPID <= 0 {
		return errors.New("etx: client_pid must be positive")
	}
	if r.ProcessStartTime <= 0 {
		return errors.New("etx: process_start_time must be positive (used for PID recycling protection)")
	}
	return nil
}

// Validate checks the completeness and sanity of a lease request.
func (r *LeaseRequest) Validate() error {
	if r.Version != ProtocolVersion {
		return fmt.Errorf("etx: unsupported protocol version %q, expected %q", r.Version, ProtocolVersion)
	}

	if r.SpiffeID != "" {
		if err := r.validateSpiffeFields(); err != nil {
			return err
		}
	} else {
		if err := r.validatePIDFields(); err != nil {
			return err
		}
	}

	if strings.TrimSpace(r.SecretName) == "" && r.Action == ActionRequestLease {
		return errors.New("etx: secret_name cannot be empty")
	}
	if r.LeaseTTL <= 0 && r.Action == ActionRequestLease {
		return errors.New("etx: lease_ttl must be positive")
	}
	return nil
}

// LeaseResponse represents Locksmith's response to an ephemeral lease request.
type LeaseResponse struct {
	Status        LeaseStatus `json:"status"`
	LeaseID       string      `json:"lease_id,omitempty"`
	SecretValue   []byte      `json:"secret_value,omitempty"`
	ExpiresAt     time.Time   `json:"expires_at,omitempty"`
	SessionTicket string      `json:"session_ticket,omitempty"`
	SpiffeID      string      `json:"spiffe_id,omitempty"`
	TTLSeconds    int64       `json:"ttl_seconds,omitempty"`
	Error         string      `json:"error,omitempty"`
}

// Zero securely wipes the secret value from memory.
func (res *LeaseResponse) Zero() {
	if res.SecretValue != nil {
		slice.ExplicitBzero(res.SecretValue)
		res.SecretValue = nil
	}
}

// ConstantTimeCompare compares a candidate secret with the response securely.
func (res *LeaseResponse) ConstantTimeCompare(candidate []byte) bool {
	if res.SecretValue == nil || candidate == nil {
		return false
	}
	return subtle.ConstantTimeCompare(res.SecretValue, candidate) == 1
}

// RevokeRequest informs Locksmith that a process finished and the lease is void.
type RevokeRequest struct {
	Version   string `json:"version"`
	Action    Action `json:"action"`
	LeaseID   string `json:"lease_id"`
	ClientPID int    `json:"client_pid"`
}

// RevokeResponse indicates whether revocation completed cleanly.
type RevokeResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

// SessionTicket allows multiple agent sub-commands to avoid biometric prompt fatigue.
type SessionTicket struct {
	TicketID       string    `json:"ticket_id"`
	PGID           int       `json:"pgid"`
	CreatedAt      time.Time `json:"created_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	AllowedSecrets []string  `json:"allowed_secrets"`
}

// IsExpired checks whether the ticket has exceeded its TTL.
func (st *SessionTicket) IsExpired() bool {
	return time.Now().After(st.ExpiresAt)
}

// PermitsSecret checks whether the ticket grants access to the specified secret key.
func (st *SessionTicket) PermitsSecret(secretName string) bool {
	if st.IsExpired() {
		return false
	}
	for _, s := range st.AllowedSecrets {
		if s == "*" || strings.EqualFold(s, secretName) {
			return true
		}
	}
	return false
}

// EncodeJSON serializes a struct to byte buffer.
func EncodeJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

// DecodeJSON deserializes byte buffer into target struct.
func DecodeJSON(data []byte, v any) error {
	return json.Unmarshal(data, v)
}
