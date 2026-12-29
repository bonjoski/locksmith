// Package gitsign implements hardware-enclosed Git commit provenance,
// acting as a drop-in Git gpg.program helper with local transparency logging.
package gitsign

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	SignatureHeader          = "-----BEGIN LOCKSMITH SIGNED COMMIT-----"
	SignatureFooter          = "-----END LOCKSMITH SIGNED COMMIT-----"
	maxGitCommitPayloadBytes = 16 * 1024 * 1024 // 16 MiB
	maxGitSigPayloadBytes    = 64 * 1024        // 64 KiB
)

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("gitsign: %s is not a regular file", path)
	}
	if fi.Size() > limit {
		return nil, fmt.Errorf("gitsign: file %s exceeded %d byte limit", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("gitsign: file %s exceeded %d byte limit", path, limit)
	}
	return data, nil
}

// CommitAttestation captures hardware-anchored / post-quantum provenance for a git commit.
type CommitAttestation struct {
	PayloadSHA512 string `json:"payload_sha512,omitempty"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
	AuthorEmail   string `json:"author_email,omitempty"`
	Timestamp     int64  `json:"timestamp"`
	KeyID         string `json:"key_id"`
	Algorithm     string `json:"alg,omitempty"`
	Signature     string `json:"signature"`
	Version       string `json:"version"`
}

// ComputeGitKeyID computes an abbreviated SHA-512 thumbprint from an ECDSA public key.
func ComputeGitKeyID(pub *ecdsa.PublicKey) string {
	h := sha512.New()
	h.Write(elliptic.MarshalCompressed(pub.Curve, pub.X, pub.Y))
	return fmt.Sprintf("LS-%X", h.Sum(nil)[:8])
}

// ComputeGitMLDSA87KeyID computes an abbreviated SHA-512 thumbprint from an ML-DSA-87 public key.
func ComputeGitMLDSA87KeyID(pub *mldsa.PublicKey) string {
	if pub == nil {
		return ""
	}
	sum := sha512.Sum512(pub.Bytes())
	return fmt.Sprintf("LS-PQC-%X", sum[:8])
}

// SignCommitPayload signs the commit buffer and generates an armored signature and attestation.
func SignCommitPayload(payload []byte, priv *ecdsa.PrivateKey, authorEmail string) (string, *CommitAttestation, error) {
	if priv == nil {
		return "", nil, errors.New("gitsign: private key is nil")
	}
	if priv.Curve != elliptic.P256() {
		return "", nil, errors.New("gitsign: hardware commit signing requires an ECDSA P-256 private key")
	}

	digest := sha512.Sum512(payload)

	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return "", nil, fmt.Errorf("gitsign: ECDSA sign failed: %w", err)
	}

	sigBytes := make([]byte, 64)
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(sigBytes[32-len(rBytes):32], rBytes)
	copy(sigBytes[64-len(sBytes):64], sBytes)

	keyID := ComputeGitKeyID(&priv.PublicKey)

	attestation := &CommitAttestation{
		PayloadSHA512: fmt.Sprintf("%x", digest[:]),
		AuthorEmail:   authorEmail,
		Timestamp:     time.Now().UTC().Unix(),
		KeyID:         keyID,
		Algorithm:     "ECDSA-SHA512",
		Signature:     base64.StdEncoding.EncodeToString(sigBytes),
		Version:       "locksmith-v3",
	}

	attBytes, err := json.Marshal(attestation)
	if err != nil {
		return "", nil, fmt.Errorf("gitsign: marshal attestation failed: %w", err)
	}

	armored := fmt.Sprintf("%s\nVersion: Locksmith v3.0 (Secure Enclave + SHA-512)\n\n%s\n%s\n",
		SignatureHeader,
		base64.StdEncoding.EncodeToString(attBytes),
		SignatureFooter,
	)

	return armored, attestation, nil
}

// SignCommitPayloadMLDSA87 signs the commit buffer with FIPS 204 ML-DSA-87 and SHA-512.
func SignCommitPayloadMLDSA87(payload []byte, priv *mldsa.PrivateKey, authorEmail string) (string, *CommitAttestation, error) {
	if priv == nil {
		return "", nil, errors.New("gitsign: ML-DSA-87 private key is nil")
	}
	if priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return "", nil, errors.New("gitsign: signing key must use ML-DSA-87")
	}

	digest := sha512.Sum512(payload)
	sig, err := priv.Sign(nil, digest[:], nil)
	if err != nil {
		return "", nil, fmt.Errorf("gitsign: ML-DSA-87 sign failed: %w", err)
	}

	attestation := &CommitAttestation{
		PayloadSHA512: fmt.Sprintf("%x", digest[:]),
		AuthorEmail:   authorEmail,
		Timestamp:     time.Now().UTC().Unix(),
		KeyID:         ComputeGitMLDSA87KeyID(priv.PublicKey()),
		Algorithm:     "ML-DSA-87",
		Signature:     base64.StdEncoding.EncodeToString(sig),
		Version:       "locksmith-v3-pqc",
	}

	attBytes, err := json.Marshal(attestation)
	if err != nil {
		return "", nil, fmt.Errorf("gitsign: marshal attestation failed: %w", err)
	}

	armored := fmt.Sprintf("%s\nVersion: Locksmith v3.0 (ML-DSA-87 / CNSA 2.0)\n\n%s\n%s\n",
		SignatureHeader,
		base64.StdEncoding.EncodeToString(attBytes),
		SignatureFooter,
	)
	return armored, attestation, nil
}

// VerifyCommitPayload extracts and cryptographically validates the commit attestation against the payload.
func VerifyCommitPayload(payload []byte, armoredSig string, pub *ecdsa.PublicKey) (*CommitAttestation, error) {
	if pub == nil {
		return nil, errors.New("gitsign: public key is nil")
	}
	if pub.Curve != elliptic.P256() {
		return nil, errors.New("gitsign: hardware commit verification requires an ECDSA P-256 public key")
	}

	// Extract base64 payload between delimiters
	start := strings.Index(armoredSig, SignatureHeader)
	end := strings.Index(armoredSig, SignatureFooter)
	if start == -1 || end == -1 || start >= end {
		return nil, errors.New("gitsign: invalid armored signature delimiters")
	}

	body := strings.TrimSpace(armoredSig[start+len(SignatureHeader) : end])
	// Skip headers if present
	lines := strings.Split(body, "\n")
	var base64Content string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "Version:") || l == "" {
			continue
		}
		base64Content = l
		break
	}

	attBytes, err := base64.StdEncoding.DecodeString(base64Content)
	if err != nil {
		return nil, fmt.Errorf("gitsign: decode attestation base64 failed: %w", err)
	}

	var att CommitAttestation
	if err := json.Unmarshal(attBytes, &att); err != nil {
		return nil, fmt.Errorf("gitsign: unmarshal attestation failed: %w", err)
	}

	// Check payload hash (SHA-512)
	expectedDigest := sha512.Sum512(payload)
	expectedHashHex := fmt.Sprintf("%x", expectedDigest[:])
	if att.PayloadSHA512 != expectedHashHex {
		return nil, fmt.Errorf("gitsign: payload hash mismatch (expected %s, got %s)", expectedHashHex, att.PayloadSHA512)
	}

	// Check cryptographic signature
	sigBytes, err := base64.StdEncoding.DecodeString(att.Signature)
	if err != nil || len(sigBytes) != 64 {
		return nil, errors.New("gitsign: invalid signature bytes in attestation")
	}

	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])

	if !ecdsa.Verify(pub, expectedDigest[:], r, s) {
		return nil, errors.New("gitsign: signature verification failed")
	}

	return &att, nil
}

// VerifyCommitPayloadMLDSA87 validates a post-quantum ML-DSA-87 + SHA-512 commit attestation.
func VerifyCommitPayloadMLDSA87(payload []byte, armoredSig string, pub *mldsa.PublicKey) (*CommitAttestation, error) {
	if pub == nil {
		return nil, errors.New("gitsign: ML-DSA-87 public key is nil")
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("gitsign: public key must use ML-DSA-87")
	}

	start := strings.Index(armoredSig, SignatureHeader)
	end := strings.Index(armoredSig, SignatureFooter)
	if start == -1 || end == -1 || start >= end {
		return nil, errors.New("gitsign: invalid armored signature delimiters")
	}

	body := strings.TrimSpace(armoredSig[start+len(SignatureHeader) : end])
	lines := strings.Split(body, "\n")
	var base64Content string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "Version:") || l == "" {
			continue
		}
		base64Content = l
		break
	}

	attBytes, err := base64.StdEncoding.DecodeString(base64Content)
	if err != nil {
		return nil, fmt.Errorf("gitsign: decode attestation base64 failed: %w", err)
	}

	var att CommitAttestation
	if err := json.Unmarshal(attBytes, &att); err != nil {
		return nil, fmt.Errorf("gitsign: unmarshal attestation failed: %w", err)
	}

	expectedDigest := sha512.Sum512(payload)
	expectedHashHex := fmt.Sprintf("%x", expectedDigest[:])
	if att.PayloadSHA512 != expectedHashHex {
		return nil, fmt.Errorf("gitsign: payload hash mismatch (expected %s, got %s)", expectedHashHex, att.PayloadSHA512)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(att.Signature)
	if err != nil || len(sigBytes) != 4627 {
		return nil, errors.New("gitsign: invalid ML-DSA-87 signature bytes in attestation")
	}

	if err := mldsa.Verify(pub, expectedDigest[:], sigBytes, nil); err != nil {
		return nil, errors.New("gitsign: ML-DSA-87 signature verification failed")
	}

	return &att, nil
}

// AppendTransparencyLog records the commit attestation to the local transparency ledger.
func AppendTransparencyLog(att *CommitAttestation, logPath string) error {
	if logPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		logDir := filepath.Join(home, ".locksmith")
		if err := os.MkdirAll(logDir, 0700); err != nil {
			return err
		}
		logPath = filepath.Join(logDir, "commit-transparency.jsonl")
	}

	f, err := os.OpenFile(filepath.Clean(logPath), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("gitsign: open log failed: %w", err)
	}
	defer func() { _ = f.Close() }()

	data, err := json.Marshal(att)
	if err != nil {
		return fmt.Errorf("gitsign: marshal log record failed: %w", err)
	}

	if _, err := f.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("gitsign: write log record failed: %w", err)
	}

	return nil
}

func parseGitArgs(args []string) (isVerify bool, statusFD int, sigFile, dataFile string) {
	statusFD = -1
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--verify" {
			isVerify = true
			if i+1 < len(args) {
				sigFile = args[i+1]
			}
			if i+2 < len(args) {
				dataFile = args[i+2]
			}
		} else if strings.HasPrefix(arg, "--status-fd=") {
			var parsedFD int
			if _, err := fmt.Sscanf(arg, "--status-fd=%d", &parsedFD); err == nil {
				statusFD = parsedFD
			}
		}
	}
	return isVerify, statusFD, sigFile, dataFile
}

func handleGitVerify(sigFile, dataFile string, stderr io.Writer, pub *ecdsa.PublicKey) (int, error) {
	if sigFile == "" || dataFile == "" {
		return 1, errors.New("gitsign: missing signature or data file for --verify")
	}
	sigBytes, err := readBoundedRegularFile(sigFile, maxGitSigPayloadBytes)
	if err != nil {
		return 1, fmt.Errorf("gitsign: read sig file failed: %w", err)
	}
	dataBytes, err := readBoundedRegularFile(dataFile, maxGitCommitPayloadBytes)
	if err != nil {
		return 1, fmt.Errorf("gitsign: read data file failed: %w", err)
	}

	att, err := VerifyCommitPayload(dataBytes, string(sigBytes), pub)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "[GNUPG:] BADSIG %s\n", err)
		return 1, err
	}

	_, _ = fmt.Fprintf(stderr, "[GNUPG:] GOODSIG %s Locksmith Enclave Attestation\n", att.KeyID)
	_, _ = fmt.Fprintf(stderr, "[GNUPG:] VALIDSIG %s %d\n", att.KeyID, att.Timestamp)
	return 0, nil
}

func handleGitSign(stdin io.Reader, stdout, stderr io.Writer, statusFD int, priv *ecdsa.PrivateKey) (int, error) {
	commitData, err := io.ReadAll(io.LimitReader(stdin, maxGitCommitPayloadBytes+1))
	if err != nil {
		return 1, fmt.Errorf("gitsign: read stdin failed: %w", err)
	}
	if int64(len(commitData)) > maxGitCommitPayloadBytes {
		return 1, fmt.Errorf("gitsign: commit payload exceeded %d byte limit", maxGitCommitPayloadBytes)
	}

	armored, att, err := SignCommitPayload(commitData, priv, "locksmith-enclave@local")
	if err != nil {
		return 1, fmt.Errorf("gitsign: sign commit failed: %w", err)
	}

	if statusFD >= 0 {
		statusMsg := fmt.Sprintf("[GNUPG:] SIG_CREATED D 10 %s %d\n", att.KeyID, att.Timestamp)
		_, _ = fmt.Fprint(stderr, statusMsg)
	}

	if err := AppendTransparencyLog(att, ""); err != nil {
		return 1, fmt.Errorf("gitsign: record commit transparency failed: %w", err)
	}

	if _, err = fmt.Fprint(stdout, armored); err != nil {
		return 1, fmt.Errorf("gitsign: write signature to stdout failed: %w", err)
	}

	return 0, nil
}

// HandleGitInvocation processes git CLI arguments when locksmith is configured as gpg.program.
func HandleGitInvocation(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer, priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey) (int, error) {
	isVerify, statusFD, sigFile, dataFile := parseGitArgs(args)
	if isVerify {
		return handleGitVerify(sigFile, dataFile, stderr, pub)
	}
	return handleGitSign(stdin, stdout, stderr, statusFD, priv)
}
