//go:build darwin && locksmith_enclave
// +build darwin,locksmith_enclave

package native

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"fmt"
	"math/big"
	"testing"
	"time"
)

func TestCryptoKitSecureEnclaveRoundTrip(t *testing.T) {
	if !EnclaveIsAvailable() {
		t.Skip("Apple Secure Enclave hardware unavailable on this host")
	}

	tag := fmt.Sprintf("sh.locksmith.v2.test.enclave.%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_ = EnclaveDeleteP256(tag)
	})

	// Non-biometric test key validates Secure Enclave generation, Keychain blob custody,
	// hardware signing, and cleanup without stalling automated test suites on Touch ID.
	pubBytes, err := EnclaveGenerateP256(tag, false)
	if err != nil {
		t.Fatalf("EnclaveGenerateP256 failed: %v", err)
	}
	defer func() {
		for i := range pubBytes {
			pubBytes[i] = 0
		}
	}()
	if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		t.Fatalf("unexpected uncompressed P-256 public key length=%d prefix=0x%02x", len(pubBytes), pubBytes[0])
	}

	curve := elliptic.P256()
	x := new(big.Int).SetBytes(pubBytes[1:33])
	y := new(big.Int).SetBytes(pubBytes[33:65])
	if !curve.IsOnCurve(x, y) {
		t.Fatal("generated Secure Enclave public key point is not on P-256 curve")
	}
	ecPub := &ecdsa.PublicKey{Curve: curve, X: x, Y: y}

	payload := []byte("locksmith-secure-enclave-ssh-handshake-test")
	sig, err := EnclaveSignP256(tag, payload)
	if err != nil {
		t.Fatalf("EnclaveSignP256 failed: %v", err)
	}
	defer func() {
		for i := range sig {
			sig[i] = 0
		}
	}()

	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
		t.Fatal("ecdsa.VerifyASN1 failed for Secure Enclave signature")
	}

	// Verify cached session signing across a second signature and explicit session clear
	SetEnclaveCachePolicy(5*time.Minute, 15*time.Minute)
	payload2 := []byte("locksmith-secure-enclave-cached-session-sign")
	sig2, err := EnclaveSignP256(tag, payload2)
	if err != nil {
		t.Fatalf("second EnclaveSignP256 failed: %v", err)
	}
	defer func() {
		for i := range sig2 {
			sig2[i] = 0
		}
	}()
	digest2 := sha256.Sum256(payload2)
	if !ecdsa.VerifyASN1(ecPub, digest2[:], sig2) {
		t.Fatal("ecdsa.VerifyASN1 failed for cached session Secure Enclave signature")
	}
	ClearEnclaveSession()

	if err := EnclaveDeleteP256(tag); err != nil {
		t.Fatalf("EnclaveDeleteP256 failed: %v", err)
	}

	if _, err := EnclaveSignP256(tag, payload); err == nil {
		t.Fatal("FAIL-OPEN: EnclaveSignP256 succeeded after key deletion")
	}
}

func TestKeychainMissingSecretSkipsBiometricPrompt(t *testing.T) {
	SetBiometricReuseDuration(5 * time.Minute)
	start := time.Now()
	val, err := Get("sh.locksmith.v2", fmt.Sprintf("test/nonexistent/%d", time.Now().UnixNano()), true, "must not prompt")
	defer func() {
		for i := range val {
			val[i] = 0
		}
	}()
	if err == nil {
		t.Fatal("expected error for non-existent secret")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("missing secret lookup stalled (likely prompted Touch ID): %v", time.Since(start))
	}
}
