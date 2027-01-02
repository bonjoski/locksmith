// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP v1 policy validation, and BONJOSKI_POLICY_LOCKSMITH
// startup enforcement for Locksmith via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Locksmith tool identifier.
	ToolName = "locksmith"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_LOCKSMITH"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_LOCKSMITH at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_LOCKSMITH fails fail-closed schema validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_LOCKSMITH policy")

// ErrPolicyBlocked is returned when a valid BONJOSKI_POLICY_LOCKSMITH policy denies an operation.
var ErrPolicyBlocked = errors.New("epvp: BONJOSKI_POLICY_LOCKSMITH denied operation")

// PolicyError wraps a redacted fail-closed validation or enforcement failure.
type PolicyError struct {
	Field   string
	Code    string
	Message string
}

func (e *PolicyError) Error() string {
	if e == nil {
		return ""
	}
	base := ErrPolicyInvalid.Error()
	if e.Code == "POLICY_BLOCK" {
		base = ErrPolicyBlocked.Error()
	}
	return fmt.Sprintf("%s: field %s (%s): %s", base, e.Field, e.Code, e.Message)
}

func (e *PolicyError) Unwrap() error {
	if e != nil && e.Code == "POLICY_BLOCK" {
		return ErrPolicyBlocked
	}
	return ErrPolicyInvalid
}

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP v1 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP v1 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Locksmith.
type Policy struct {
	BiometricRequired            bool     `json:"biometric_required"`
	BiometricAmortizationSeconds int      `json:"biometric_amortization_seconds"`
	MaxLeaseDurationMinutes      int      `json:"max_lease_duration_minutes"`
	DPoPProofEnforced            bool     `json:"dpop_proof_enforced"`
	InMemorySlicingEnabled       bool     `json:"in_memory_slicing_enabled"`
	CertIssuanceEnabled          bool     `json:"cert_issuance_enabled"`
	AllowedCertDomains           []string `json:"allowed_cert_domains"`
	MaxCertTTLHours              int      `json:"max_cert_ttl_hours"`
	AllowedKeyAlgorithms         []string `json:"allowed_key_algorithms"`
	SPIFFEAuthorityDomain        string   `json:"spiffe_authority_domain"`
	AllowedSPIFFEIDPatterns      []string `json:"allowed_spiffe_id_patterns"`
	MaxBurstSVIDsPerSec          int      `json:"max_burst_svids_per_sec"`
	MCPEnabled                   bool     `json:"mcp_enabled"`
	AllowedMCPTools              []string `json:"allowed_mcp_tools"`
	DisallowedSecretPrefixes     []string `json:"disallowed_secret_prefixes"`
}

// DefaultPolicy returns Locksmith's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		BiometricRequired:            true,
		BiometricAmortizationSeconds: 300,
		MaxLeaseDurationMinutes:      15,
		DPoPProofEnforced:            true,
		InMemorySlicingEnabled:       true,
		CertIssuanceEnabled:          true,
		AllowedCertDomains:           []string{"*.bonjo.dev", "localhost", "127.0.0.1", "*.internal"},
		MaxCertTTLHours:              24,
		AllowedKeyAlgorithms:         []string{"ML-DSA-87", "Ed25519", "ECDSA_P256", "ECDSA_P384"},
		SPIFFEAuthorityDomain:        "bonjo.dev",
		AllowedSPIFFEIDPatterns:      []string{"spiffe://bonjo.dev/agent/*", "spiffe://bonjo.dev/workload/*"},
		MaxBurstSVIDsPerSec:          32,
		MCPEnabled:                   true,
		AllowedMCPTools:              []string{"get_secret", "list_secrets"},
		DisallowedSecretPrefixes:     []string{"ROOT_", "PROD_MASTER_"},
	}
}

// CheckSecretNameAllowed rejects secret names matching disallowed_secret_prefixes (case-insensitive).
func (p Policy) CheckSecretNameAllowed(name string) error {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return nil
	}
	for _, rawPrefix := range p.DisallowedSecretPrefixes {
		prefix := strings.ToUpper(strings.TrimSpace(rawPrefix))
		if prefix != "" && strings.HasPrefix(upper, prefix) {
			return &PolicyError{
				Field:   "disallowed_secret_prefixes",
				Code:    "POLICY_BLOCK",
				Message: "secret name is blocked by disallowed_secret_prefixes policy",
			}
		}
	}
	return nil
}

// CheckMCPToolAllowed enforces exact allowlist matching against allowed_mcp_tools
// (normalizing an optional "locksmith_" MCP prefix). Empty allowlists fail closed (deny-all).
func (p Policy) CheckMCPToolAllowed(toolName string) error {
	if !p.MCPEnabled {
		return &PolicyError{
			Field:   "mcp_enabled",
			Code:    "POLICY_BLOCK",
			Message: "Locksmith MCP server is disabled by mcp_enabled=false policy",
		}
	}
	if len(p.AllowedMCPTools) == 0 {
		return &PolicyError{
			Field:   "allowed_mcp_tools",
			Code:    "POLICY_BLOCK",
			Message: "empty allowed_mcp_tools policy denies all MCP tools",
		}
	}
	target := strings.TrimPrefix(strings.ToLower(toolName), "locksmith_")
	if target == "" || toolName != strings.TrimSpace(toolName) {
		return &PolicyError{
			Field:   "allowed_mcp_tools",
			Code:    "POLICY_BLOCK",
			Message: "invalid MCP tool name rejected by allowed_mcp_tools policy",
		}
	}
	for _, raw := range p.AllowedMCPTools {
		allowed := strings.TrimPrefix(strings.ToLower(raw), "locksmith_")
		if allowed != "" && target == allowed {
			return nil
		}
	}
	return &PolicyError{
		Field:   "allowed_mcp_tools",
		Code:    "POLICY_BLOCK",
		Message: "MCP tool is not permitted by allowed_mcp_tools policy",
	}
}

// MaxLeaseSeconds returns max_lease_duration_minutes converted to seconds, clamped to hardCapSec when > 0.
func (p Policy) MaxLeaseSeconds(hardCapSec int) int {
	limit := p.MaxLeaseDurationMinutes * 60
	if limit <= 0 {
		return hardCapSec
	}
	if hardCapSec > 0 && limit > hardCapSec {
		return hardCapSec
	}
	return limit
}

// CheckCertTTL rejects requested certificate validity exceeding max_cert_ttl_hours.
func (p Policy) CheckCertTTL(ttl time.Duration) error {
	if !p.CertIssuanceEnabled {
		return &PolicyError{
			Field:   "cert_issuance_enabled",
			Code:    "POLICY_BLOCK",
			Message: "certificate issuance is disabled by cert_issuance_enabled=false policy",
		}
	}
	if p.MaxCertTTLHours > 0 && (ttl < 0 || ttl > time.Duration(p.MaxCertTTLHours)*time.Hour) {
		return &PolicyError{
			Field:   "max_cert_ttl_hours",
			Code:    "POLICY_BLOCK",
			Message: fmt.Sprintf("requested certificate TTL exceeds max_cert_ttl_hours limit (%dh)", p.MaxCertTTLHours),
		}
	}
	return nil
}

func isValidSPIFFEURI(raw string) bool {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return false
	}
	if !strings.HasPrefix(raw, "spiffe://") {
		return false
	}
	if strings.ContainsAny(raw, "?#% \t\r\n\\") || strings.Contains(raw, "..") {
		return false
	}
	rest := strings.TrimPrefix(raw, "spiffe://")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash >= len(rest)-1 {
		return false
	}
	return true
}

// CheckSPIFFEIDAllowed matches a canonical SPIFFE URI against allowed_spiffe_id_patterns.
// Empty allowlists fail closed (deny-all), and wildcards are strictly limited to trailing "/*".
func (p Policy) CheckSPIFFEIDAllowed(spiffeID string) error {
	if len(p.AllowedSPIFFEIDPatterns) == 0 {
		return &PolicyError{
			Field:   "allowed_spiffe_id_patterns",
			Code:    "POLICY_BLOCK",
			Message: "empty allowed_spiffe_id_patterns policy denies all SPIFFE IDs",
		}
	}
	if !isValidSPIFFEURI(spiffeID) {
		return &PolicyError{
			Field:   "allowed_spiffe_id_patterns",
			Code:    "POLICY_BLOCK",
			Message: "SPIFFE ID failed canonical URI validation",
		}
	}
	for _, pat := range p.AllowedSPIFFEIDPatterns {
		if pat == "" || pat != strings.TrimSpace(pat) || !strings.HasPrefix(pat, "spiffe://") {
			continue
		}
		if strings.HasSuffix(pat, "/*") {
			prefix := strings.TrimSuffix(pat, "*") // preserves trailing '/'
			if strings.HasPrefix(spiffeID, prefix) && len(spiffeID) > len(prefix) {
				return nil
			}
		} else if !strings.Contains(pat, "*") && spiffeID == pat {
			return nil
		}
	}
	return &PolicyError{
		Field:   "allowed_spiffe_id_patterns",
		Code:    "POLICY_BLOCK",
		Message: "SPIFFE ID is not permitted by allowed_spiffe_id_patterns policy",
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of the embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_LOCKSMITH if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		if pe, ok := errors.AsType[*kitepvp.PolicyError](err); ok {
			field := pe.Field
			if pe.Code == "UNKNOWN_FIELD" {
				field = "$"
			}
			return Policy{}, true, &PolicyError{Field: field, Code: pe.Code, Message: pe.Message}
		}
		return Policy{}, true, &PolicyError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}
	}
	if errs := validateTrimmedSlices(pol); len(errs) > 0 {
		return Policy{}, true, &PolicyError{Field: errs[0].Field, Code: errs[0].Code, Message: errs[0].Message}
	}
	return pol, true, nil
}

// DecodePolicyBlock validates and decodes a raw Locksmith policy JSON block.
func DecodePolicyBlock(raw []byte) (Policy, error) {
	pol, _, err := LoadFromEnvValue(string(raw), true)
	return pol, err
}

// ValidateReader reads an EPVP v1 JSON request from r and validates the policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP v1 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	resp.Errors = normalizeValidationErrors(resp.Errors)
	if !resp.Valid {
		return resp
	}
	var req Request
	if err := json.Unmarshal(bytes.TrimSpace(raw), &req); err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}}
		resp.Valid = false
		return resp
	}
	if extra := postValidatePolicy(req.Policy); len(extra) > 0 {
		resp.Errors = append(resp.Errors, extra...)
		resp.Valid = false
	}
	return resp
}

// ValidatePolicyBlock validates a raw policy JSON object against the embedded PPMS v1 schema.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) []ValidationError {
	errs, _ := validator().ValidatePolicyBlock(rawPolicy)
	errs = normalizeValidationErrors(errs)
	if len(errs) > 0 {
		return errs
	}
	return postValidatePolicy(rawPolicy)
}

func normalizeValidationErrors(errs []ValidationError) []ValidationError {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "$"
		}
	}
	return errs
}

func postValidatePolicy(rawPolicy []byte) []ValidationError {
	var pol Policy
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return []ValidationError{{Field: "policy", Code: "MALFORMED_JSON", Message: "failed to decode policy object"}}
	}
	return validateTrimmedSlices(pol)
}

func validateTrimmedSlices(pol Policy) []ValidationError {
	var errs []ValidationError
	check := func(field string, items []string) {
		for i, s := range items {
			if strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
				errs = append(errs, ValidationError{
					Field:   fmt.Sprintf("%s[%d]", field, i),
					Code:    "INVALID_VALUE",
					Message: fmt.Sprintf("%s[%d] invalid string", field, i),
				})
			}
		}
	}
	check("allowed_cert_domains", pol.AllowedCertDomains)
	check("allowed_key_algorithms", pol.AllowedKeyAlgorithms)
	check("allowed_spiffe_id_patterns", pol.AllowedSPIFFEIDPatterns)
	check("allowed_mcp_tools", pol.AllowedMCPTools)
	check("disallowed_secret_prefixes", pol.DisallowedSecretPrefixes)
	return errs
}
