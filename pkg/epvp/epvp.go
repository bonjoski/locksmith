// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP v1 policy validation, and BONJOSKI_POLICY_LOCKSMITH
// startup enforcement for Locksmith.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = "1.0"
	// ToolName is the canonical Locksmith tool identifier.
	ToolName = "locksmith"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_LOCKSMITH"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_LOCKSMITH at 64 KiB.
	MaxEnvPolicyBytes = 64 << 10
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = MaxEnvPolicyBytes
	// MaxArrayItems caps per-field list lengths to prevent resource exhaustion.
	MaxArrayItems = 256
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = 512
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
type Request struct {
	ProtocolVersion string          `json:"protocol_version"`
	Tool            string          `json:"tool"`
	Policy          json.RawMessage `json:"policy"`
}

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Response is the EPVP v1 validation response envelope.
type Response struct {
	ProtocolVersion string            `json:"protocol_version"`
	Tool            string            `json:"tool"`
	Valid           bool              `json:"valid"`
	Errors          []ValidationError `json:"errors,omitempty"`
	Warnings        []string          `json:"warnings,omitempty"`
}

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

type itemSchema struct {
	Type    string `json:"type"`
	Pattern string `json:"pattern"`
	Enum    []any  `json:"enum"`
	re      *regexp.Regexp
}

type propSchema struct {
	Type      string      `json:"type"`
	Enum      []any       `json:"enum"`
	Minimum   *float64    `json:"minimum"`
	Maximum   *float64    `json:"maximum"`
	MinLength *int        `json:"minLength"`
	MaxLength *int        `json:"maxLength"`
	Pattern   string      `json:"pattern"`
	Items     *itemSchema `json:"items"`
	re        *regexp.Regexp
}

type manifestSchema struct {
	Tool   string `json:"tool"`
	Schema struct {
		Required             []string              `json:"required"`
		AdditionalProperties *bool                 `json:"additionalProperties"`
		Properties           map[string]propSchema `json:"properties"`
	} `json:"schema"`
}

var (
	schemaOnce sync.Once
	parsedSpec manifestSchema
)

func loadSchema() *manifestSchema {
	schemaOnce.Do(func() {
		if err := json.Unmarshal(embeddedManifest, &parsedSpec); err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		for k, p := range parsedSpec.Schema.Properties {
			if p.Pattern != "" {
				p.re = regexp.MustCompile(p.Pattern)
			}
			if p.Items != nil && p.Items.Pattern != "" {
				p.Items.re = regexp.MustCompile(p.Items.Pattern)
			}
			parsedSpec.Schema.Properties[k] = p
		}
	})
	return &parsedSpec
}

// ManifestBytes returns a copy of the embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	out := make([]byte, len(embeddedManifest))
	copy(out, embeddedManifest)
	return out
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
	if len(raw) > MaxEnvPolicyBytes {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "PAYLOAD_TOO_LARGE",
			Message: fmt.Sprintf("%s exceeds %d byte cap", PolicyEnvVar, MaxEnvPolicyBytes),
		}
	}
	if strings.TrimSpace(raw) == "" {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "EMPTY_INPUT",
			Message: fmt.Sprintf("%s is set but empty", PolicyEnvVar),
		}
	}

	errs := ValidatePolicyBlock([]byte(raw))
	if len(errs) > 0 {
		return Policy{}, true, &PolicyError{
			Field:   errs[0].Field,
			Code:    errs[0].Code,
			Message: errs[0].Message,
		}
	}

	pol := DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return Policy{}, true, &PolicyError{
			Field:   "$",
			Code:    "MALFORMED_JSON",
			Message: "failed to decode policy object",
		}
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
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	req, envErr := decodeEnvelope(raw)
	if envErr != nil {
		resp.Errors = []ValidationError{*envErr}
		return resp
	}
	resp.Errors = append(resp.Errors, validateHeader(req)...)
	trimmedPol := bytes.TrimSpace(req.Policy)
	if len(trimmedPol) == 0 || bytes.Equal(trimmedPol, []byte("null")) {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "REQUIRED_FIELD", Message: "policy object is required"})
		return resp
	}
	if len(trimmedPol) > MaxEnvPolicyBytes {
		resp.Errors = append(resp.Errors, ValidationError{Field: "policy", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes)})
		return resp
	}
	resp.Errors = append(resp.Errors, ValidatePolicyBlock(req.Policy)...)
	resp.Valid = len(resp.Errors) == 0
	return resp
}

func decodeEnvelope(raw []byte) (Request, *ValidationError) {
	if len(raw) > MaxRequestBytes {
		return Request{}, &ValidationError{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "duplicate or malformed JSON keys in EPVP request"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "invalid EPVP request JSON"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Request{}, &ValidationError{Field: "$", Code: "TRAILING_DATA", Message: "unexpected trailing data after EPVP request"}
	}
	if err := validateExactEnvelopeKeys(raw); err != nil {
		return Request{}, &ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "EPVP envelope keys must match canonical lowercase names"}
	}
	return req, nil
}

func validateHeader(req Request) []ValidationError {
	var errs []ValidationError
	if req.ProtocolVersion != ProtocolVersion {
		errs = append(errs, ValidationError{Field: "protocol_version", Code: "UNSUPPORTED_PROTOCOL", Message: fmt.Sprintf("expected protocol_version %q", ProtocolVersion)})
	}
	if req.Tool != ToolName {
		errs = append(errs, ValidationError{Field: "tool", Code: "TOOL_MISMATCH", Message: fmt.Sprintf("expected tool %q", ToolName)})
	}
	return errs
}

// ValidatePolicyBlock validates a raw policy JSON object against the embedded PPMS v1 schema.
// All error messages are redacted and never echo raw policy values.
func ValidatePolicyBlock(rawPolicy []byte) []ValidationError {
	if len(bytes.TrimSpace(rawPolicy)) > MaxEnvPolicyBytes {
		return []ValidationError{{Field: "policy", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("policy object exceeds %d byte cap", MaxEnvPolicyBytes)}}
	}
	obj, decErr := decodePolicyObject(rawPolicy)
	if decErr != nil {
		return []ValidationError{*decErr}
	}
	spec := loadSchema()
	var errs []ValidationError
	errs = append(errs, checkUnknownAndRequired(spec, obj)...)
	for _, k := range sortedKeys(obj) {
		prop, known := spec.Schema.Properties[k]
		if !known {
			continue
		}
		errs = append(errs, validateProperty(k, prop, obj[k])...)
	}
	return errs
}

func decodePolicyObject(raw []byte) (map[string]any, *ValidationError) {
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, &ValidationError{Field: "policy", Code: "MALFORMED_JSON", Message: "duplicate or malformed JSON keys in policy object"}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return nil, &ValidationError{Field: "policy", Code: "INVALID_TYPE", Message: "policy must be a JSON object"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &ValidationError{Field: "policy", Code: "TRAILING_DATA", Message: "unexpected trailing data in policy object"}
	}
	return obj, nil
}

func validateExactEnvelopeKeys(raw []byte) error {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return err
	}
	for k := range top {
		if k != "protocol_version" && k != "tool" && k != "policy" {
			return fmt.Errorf("non-canonical envelope key")
		}
	}
	return nil
}

func rejectDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return checkDuplicateTokens(dec)
}

const maxJSONDepth = 16

type dupCheckFrame struct {
	isObj     bool
	expectKey bool
	seen      map[string]struct{}
}

func pushDupFrame(stack []dupCheckFrame, isObj bool) ([]dupCheckFrame, error) {
	if len(stack) >= maxJSONDepth {
		return nil, fmt.Errorf("JSON nesting depth exceeds %d", maxJSONDepth)
	}
	if len(stack) > 0 && stack[len(stack)-1].isObj && stack[len(stack)-1].expectKey {
		return nil, fmt.Errorf("expected object key")
	}
	f := dupCheckFrame{isObj: isObj, expectKey: isObj}
	if isObj {
		f.seen = make(map[string]struct{})
	}
	return append(stack, f), nil
}

func popDupFrame(stack []dupCheckFrame, d json.Delim) ([]dupCheckFrame, error) {
	if len(stack) == 0 {
		return nil, fmt.Errorf("unexpected closing delimiter")
	}
	top := stack[len(stack)-1]
	if (d == '}' && !top.isObj) || (d == ']' && top.isObj) {
		return nil, fmt.Errorf("mismatched closing delimiter")
	}
	if top.isObj && !top.expectKey {
		return nil, fmt.Errorf("expected object value")
	}
	stack = stack[:len(stack)-1]
	if len(stack) > 0 && stack[len(stack)-1].isObj {
		stack[len(stack)-1].expectKey = true
	}
	return stack, nil
}

func handleDupScalar(stack []dupCheckFrame, tok json.Token) error {
	if len(stack) == 0 || !stack[len(stack)-1].isObj {
		return nil
	}
	top := &stack[len(stack)-1]
	if !top.expectKey {
		top.expectKey = true
		return nil
	}
	k, ok := tok.(string)
	if !ok {
		return fmt.Errorf("expected object key")
	}
	if _, dup := top.seen[k]; dup {
		return fmt.Errorf("duplicate key")
	}
	top.seen[k] = struct{}{}
	top.expectKey = false
	return nil
}

func checkDuplicateTokens(dec *json.Decoder) error {
	var stack []dupCheckFrame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if len(stack) != 0 {
				return fmt.Errorf("unexpected EOF")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				stack, err = pushDupFrame(stack, d == '{')
			} else {
				stack, err = popDupFrame(stack, d)
			}
		} else {
			err = handleDupScalar(stack, tok)
		}
		if err != nil {
			return err
		}
	}
}

func checkUnknownAndRequired(spec *manifestSchema, obj map[string]any) []ValidationError {
	var errs []ValidationError
	denyAdditional := spec.Schema.AdditionalProperties == nil || !*spec.Schema.AdditionalProperties
	if denyAdditional {
		for _, k := range sortedKeys(obj) {
			if _, ok := spec.Schema.Properties[k]; !ok {
				errs = append(errs, ValidationError{Field: "$", Code: "UNKNOWN_FIELD", Message: "unknown policy field rejected (additionalProperties=false)"})
			}
		}
	}
	for _, reqField := range spec.Schema.Required {
		if _, ok := obj[reqField]; !ok {
			errs = append(errs, ValidationError{Field: reqField, Code: "REQUIRED_FIELD", Message: fmt.Sprintf("%s is required", reqField)})
		}
	}
	return errs
}

func validateProperty(field string, prop propSchema, val any) []ValidationError {
	switch prop.Type {
	case "string":
		return validateString(field, prop, val)
	case "boolean":
		if _, ok := val.(bool); !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a boolean"}}
		}
	case "integer":
		return validateInt(field, prop, val)
	case "number":
		return validateNumber(field, prop, val)
	case "array":
		return validateArray(field, prop, val)
	case "object":
		if _, ok := val.(map[string]any); !ok {
			return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an object"}}
		}
	}
	return nil
}

func validateString(field string, prop propSchema, val any) []ValidationError {
	s, ok := val.(string)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a string"}}
	}
	if len(s) > MaxStringLen || hasControlChars(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " contains control chars or exceeds max length"}}
	}
	if prop.MinLength != nil && len(s) < *prop.MinLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " shorter than minLength"}}
	}
	if prop.MaxLength != nil && len(s) > *prop.MaxLength {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " exceeds maxLength"}}
	}
	if prop.re != nil && !prop.re.MatchString(s) {
		return []ValidationError{{Field: field, Code: "INVALID_VALUE", Message: field + " failed pattern validation"}}
	}
	if len(prop.Enum) > 0 && !inEnum(prop.Enum, s) {
		return []ValidationError{{Field: field, Code: "INVALID_ENUM", Message: field + " value not allowed"}}
	}
	return nil
}

func validateInt(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok || strings.ContainsAny(num.String(), ".eE") {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an integer"}}
	}
	n, err := num.Int64()
	if err != nil || n == math.MinInt64 {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a valid integer"}}
	}
	f := float64(n)
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func validateNumber(field string, prop propSchema, val any) []ValidationError {
	num, ok := val.(json.Number)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be a number"}}
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be finite"}}
	}
	if (prop.Minimum != nil && f < *prop.Minimum) || (prop.Maximum != nil && f > *prop.Maximum) {
		return []ValidationError{{Field: field, Code: "OUT_OF_RANGE", Message: field + " value out of allowed range"}}
	}
	return nil
}

func validateArray(field string, prop propSchema, val any) []ValidationError {
	arr, ok := val.([]any)
	if !ok {
		return []ValidationError{{Field: field, Code: "INVALID_TYPE", Message: field + " must be an array"}}
	}
	if len(arr) > MaxArrayItems {
		return []ValidationError{{Field: field, Code: "LIMIT_EXCEEDED", Message: field + " exceeds max items"}}
	}
	if prop.Items == nil {
		return nil
	}
	var errs []ValidationError
	for i, elem := range arr {
		if e := validateArrayItem(fmt.Sprintf("%s[%d]", field, i), prop.Items, elem); e != nil {
			errs = append(errs, *e)
		}
	}
	return errs
}

func validateArrayItem(field string, item *itemSchema, elem any) *ValidationError {
	switch item.Type {
	case "string":
		s, ok := elem.(string)
		if !ok {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be a string"}
		}
		if len(s) > MaxStringLen || hasControlChars(s) || strings.TrimSpace(s) == "" || s != strings.TrimSpace(s) {
			return &ValidationError{Field: field, Code: "INVALID_VALUE", Message: field + " invalid string"}
		}
		if item.re != nil && !item.re.MatchString(s) {
			return &ValidationError{Field: field, Code: "INVALID_VALUE", Message: field + " failed pattern match"}
		}
		if len(item.Enum) > 0 && !inEnum(item.Enum, s) {
			return &ValidationError{Field: field, Code: "INVALID_ENUM", Message: field + " value not allowed"}
		}
	case "integer":
		num, ok := elem.(json.Number)
		if !ok || strings.ContainsAny(num.String(), ".eE") {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " must be an integer"}
		}
		if _, err := num.Int64(); err != nil {
			return &ValidationError{Field: field, Code: "INVALID_TYPE", Message: field + " invalid integer"}
		}
	}
	return nil
}

func inEnum(enum []any, target string) bool {
	for _, e := range enum {
		if s, ok := e.(string); ok && s == target {
			return true
		}
	}
	return false
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
