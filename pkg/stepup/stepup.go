package stepup

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/native"
)

const (
	// MLDSA87SeedSize is the exact FIPS 204 ML-DSA-87 private key seed length in bytes.
	MLDSA87SeedSize = 32
	// MLDSA87SignatureSize is the exact FIPS 204 ML-DSA-87 signature length in bytes.
	MLDSA87SignatureSize = 4627
)

// Severity represents the criticality level of the step-up authorization challenge.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// NormalizeSeverity sanitizes and normalizes the severity string.
func NormalizeSeverity(s string) Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case string(SeverityCritical):
		return SeverityCritical
	case string(SeverityHigh):
		return SeverityHigh
	case string(SeverityMedium):
		return SeverityMedium
	case string(SeverityLow):
		return SeverityLow
	default:
		return SeverityCritical
	}
}

// StepUpRequest defines the input to a biometric step-up challenge.
type StepUpRequest struct {
	Challenge  string        `json:"challenge"`
	Severity   Severity      `json:"severity"`
	TTL        time.Duration `json:"ttl,omitempty"`
	Audience   string        `json:"audience,omitempty"`
	WorkloadID string        `json:"workload_id,omitempty"`
}

// AttestationClaims contains the cryptographic attestation payload.
type AttestationClaims struct {
	TokenID    string   `json:"jti"`
	Issuer     string   `json:"iss"`
	Subject    string   `json:"sub"`
	Audience   string   `json:"aud,omitempty"`
	Challenge  string   `json:"challenge"`
	Severity   Severity `json:"severity"`
	AuthMethod string   `json:"auth_method"`
	Platform   string   `json:"platform"`
	IssuedAt   int64    `json:"iat"`
	ExpiresAt  int64    `json:"exp"`
}

// AttestationToken represents the complete ML-DSA-87 signed verification attestation token.
type AttestationToken struct {
	Claims    AttestationClaims `json:"claims"`
	Signature string            `json:"signature"`
	RawToken  string            `json:"raw_token"`
	PublicKey string            `json:"public_key"`
}

// BiometricAuthenticator abstracts the native platform biometric check.
type BiometricAuthenticator func(prompt string) error

var (
	keyMu         sync.Mutex
	cachedPrivKey *mldsa.PrivateKey
)

type options struct {
	authenticator BiometricAuthenticator
	privateKey    *mldsa.PrivateKey
}

// Option configures step-up authorization behavior.
type Option func(*options)

// WithAuthenticator overrides the biometric authentication implementation (e.g. for testing).
func WithAuthenticator(auth BiometricAuthenticator) Option {
	return func(o *options) {
		o.authenticator = auth
	}
}

// WithPrivateKey provides an explicit ML-DSA-87 private key for signing attestation tokens.
func WithPrivateKey(priv *mldsa.PrivateKey) Option {
	return func(o *options) {
		o.privateKey = priv
	}
}

// DefaultKeyPath returns the persistent path to the ML-DSA-87 attestation seed keypair.
func DefaultKeyPath() string {
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".locksmith", "attestation_mldsa87.key")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("locksmith-attestation-mldsa87-%d.key", os.Getuid()))
}

func readExistingAttestationKey(root *os.Root, base, keyPath string) (*mldsa.PrivateKey, error) {
	lfi, lerr := root.Lstat(base)
	if lerr != nil {
		return nil, lerr
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("step-up: refusing symlinked or non-regular key file %s", keyPath)
	}
	f, oerr := root.OpenFile(base, os.O_RDONLY|openNoFollowFlag, 0)
	if oerr != nil {
		return nil, fmt.Errorf("step-up: failed opening key file: %w", oerr)
	}
	defer func() { _ = f.Close() }()
	fdInfo, serr := f.Stat()
	if serr != nil {
		return nil, fmt.Errorf("step-up: failed stating key fd: %w", serr)
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lfi, fdInfo) {
		return nil, errors.New("step-up: key file identity changed during open")
	}
	if runtime.GOOS != "windows" && fdInfo.Mode().Perm() != 0600 {
		return nil, fmt.Errorf("step-up: refusing key file %s with insecure permissions %04o (expected 0600)", keyPath, fdInfo.Mode().Perm())
	}
	data, rerr := io.ReadAll(io.LimitReader(f, MLDSA87SeedSize+1))
	if rerr != nil {
		return nil, fmt.Errorf("step-up: failed reading key seed: %w", rerr)
	}
	defer clear(data)
	if len(data) != MLDSA87SeedSize {
		return nil, fmt.Errorf("step-up: corrupt key file %s (expected %d-byte ML-DSA-87 seed, got %d)", keyPath, MLDSA87SeedSize, len(data))
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), data)
}

func writeAndPublishAttestationKey(root *os.Root, base, keyPath string, priv *mldsa.PrivateKey) (*mldsa.PrivateKey, error) {
	seed := priv.Bytes()
	defer clear(seed)

	var suffixBytes [8]byte
	_, _ = rand.Read(suffixBytes[:])
	tmpName := "." + base + "." + hex.EncodeToString(suffixBytes[:]) + ".tmp"
	tf, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|openNoFollowFlag, 0600)
	if err != nil {
		return nil, fmt.Errorf("step-up: failed creating temp key file: %w", err)
	}
	if _, werr := tf.Write(seed); werr != nil {
		_ = tf.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("step-up: failed writing key seed: %w", werr)
	}
	if serr := tf.Sync(); serr != nil {
		_ = tf.Close()
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("step-up: failed syncing key seed: %w", serr)
	}
	if cerr := tf.Close(); cerr != nil {
		_ = root.Remove(tmpName)
		return nil, fmt.Errorf("step-up: failed closing temp key file: %w", cerr)
	}

	if lerr := root.Link(tmpName, base); lerr != nil {
		_ = root.Remove(tmpName)
		if errors.Is(lerr, os.ErrExist) {
			return readExistingAttestationKey(root, base, keyPath)
		}
		return nil, fmt.Errorf("step-up: failed publishing key file: %w", lerr)
	}
	_ = root.Remove(tmpName)
	return priv, nil
}

// GetOrGenerateAttestationKey retrieves or atomically initializes the local ML-DSA-87 signing key
// fail-closed (refusing symlinks, non-0600 permissions, and concurrent cold-start overwrites).
func GetOrGenerateAttestationKey() (*mldsa.PrivateKey, error) {
	keyMu.Lock()
	defer keyMu.Unlock()

	if cachedPrivKey != nil {
		return cachedPrivKey, nil
	}

	keyPath := DefaultKeyPath()
	dir := filepath.Dir(keyPath)
	base := filepath.Base(keyPath)

	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("step-up: failed creating key directory: %w", err)
	}
	dirInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("step-up: failed stating key directory: %w", err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("step-up: refusing symlinked key directory %s", dir)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("step-up: failed confining key directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	if priv, rerr := readExistingAttestationKey(root, base, keyPath); rerr == nil {
		cachedPrivKey = priv
		return cachedPrivKey, nil
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return nil, rerr
	}

	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("step-up: failed to generate ML-DSA-87 attestation key: %w", err)
	}

	published, err := writeAndPublishAttestationKey(root, base, keyPath, priv)
	if err != nil {
		return nil, err
	}
	cachedPrivKey = published
	return cachedPrivKey, nil
}

// GetAttestationPublicKey returns the corresponding ML-DSA-87 public key.
func GetAttestationPublicKey() (*mldsa.PublicKey, error) {
	priv, err := GetOrGenerateAttestationKey()
	if err != nil {
		return nil, err
	}
	return priv.PublicKey(), nil
}

// PlatformAuthMethod returns the standard platform biometric identifier.
func PlatformAuthMethod() string {
	switch runtime.GOOS {
	case "darwin":
		return "TouchID_LocalAuthentication"
	case "windows":
		return "WindowsHello_UserConsentVerifier"
	default:
		return "Biometric_PAM_Polkit"
	}
}

// Authorize triggers the native platform biometric challenge and returns an ML-DSA-87 signed attestation token.
func Authorize(ctx context.Context, req StepUpRequest, opts ...Option) (*AttestationToken, error) {
	if strings.TrimSpace(req.Challenge) == "" {
		return nil, errors.New("step-up: challenge description cannot be empty")
	}

	cfg := &options{
		authenticator: native.AuthenticateBiometric,
	}
	for _, opt := range opts {
		opt(cfg)
	}

	severity := NormalizeSeverity(string(req.Severity))

	// Format platform prompt
	prompt := fmt.Sprintf("[Locksmith %s] %s", severity, req.Challenge)

	// Trigger native biometric challenge (Touch ID on macOS, Windows Hello on Windows)
	if err := cfg.authenticator(prompt); err != nil {
		return nil, fmt.Errorf("step-up authorization rejected: %w", err)
	}

	// Retrieve or generate ML-DSA-87 signing key
	privKey := cfg.privateKey
	if privKey == nil {
		var err error
		privKey, err = GetOrGenerateAttestationKey()
		if err != nil {
			return nil, fmt.Errorf("step-up: failed to obtain signing key: %w", err)
		}
	}
	if privKey.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("step-up: signing key must use ML-DSA-87")
	}
	pubKey := privKey.PublicKey()

	// TTL calculation (defaults to 5 minutes)
	ttl := req.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if ttl > 1*time.Hour {
		ttl = 1 * time.Hour
	}

	now := time.Now()
	exp := now.Add(ttl)

	// Generate unique TokenID
	tokenIDBytes := make([]byte, 16)
	if _, err := rand.Read(tokenIDBytes); err != nil {
		return nil, fmt.Errorf("step-up: failed to generate token ID: %w", err)
	}
	tokenID := "attest-" + hex.EncodeToString(tokenIDBytes)

	// Resolve subject
	subject := os.Getenv("USER")
	if subject == "" {
		subject = "workload"
	}

	claims := AttestationClaims{
		TokenID:    tokenID,
		Issuer:     "sh.locksmith.v2",
		Subject:    subject,
		Audience:   req.Audience,
		Challenge:  req.Challenge,
		Severity:   severity,
		AuthMethod: PlatformAuthMethod(),
		Platform:   runtime.GOOS,
		IssuedAt:   now.Unix(),
		ExpiresAt:  exp.Unix(),
	}

	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return nil, fmt.Errorf("step-up: failed to serialize claims: %w", err)
	}

	sig, err := privKey.Sign(nil, claimsJSON, nil)
	if err != nil {
		return nil, fmt.Errorf("step-up: ML-DSA-87 signing failed: %w", err)
	}

	payloadB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	pubB64 := base64.RawURLEncoding.EncodeToString(pubKey.Bytes())

	rawToken := fmt.Sprintf("%s.%s", payloadB64, sigB64)

	return &AttestationToken{
		Claims:    claims,
		Signature: sigB64,
		RawToken:  rawToken,
		PublicKey: pubB64,
	}, nil
}

// Verify validates the ML-DSA-87 cryptographic signature and expiration of an attestation token.
func Verify(rawToken string, pubKey *mldsa.PublicKey) (*AttestationToken, error) {
	if pubKey == nil {
		return nil, errors.New("step-up: public key is nil")
	}
	if pubKey.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("step-up: public key must use ML-DSA-87")
	}
	if strings.ContainsAny(rawToken, "\r\n") {
		return nil, errors.New("step-up: token contains forbidden line breaks")
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 2 {
		return nil, errors.New("step-up: invalid token format, expected payload.signature")
	}

	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("step-up: invalid claims encoding: %w", err)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("step-up: invalid signature encoding: %w", err)
	}
	if len(sig) != MLDSA87SignatureSize {
		return nil, errors.New("step-up: cryptographic attestation signature verification failed")
	}

	if err := mldsa.Verify(pubKey, claimsJSON, sig, nil); err != nil {
		return nil, errors.New("step-up: cryptographic attestation signature verification failed")
	}

	var claims AttestationClaims
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return nil, fmt.Errorf("step-up: malformed claims: %w", err)
	}

	// Verify expiration
	if time.Now().Unix() > claims.ExpiresAt {
		return nil, fmt.Errorf("step-up: attestation token expired at %s", time.Unix(claims.ExpiresAt, 0).UTC().Format(time.RFC3339))
	}

	return &AttestationToken{
		Claims:    claims,
		Signature: parts[1],
		RawToken:  rawToken,
		PublicKey: base64.RawURLEncoding.EncodeToString(pubKey.Bytes()),
	}, nil
}
