package assertion

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

func TestSignAndVerifyJWTAssertion(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	req := ClientAssertionRequest{
		Audience: "https://idp.example.com/oauth/v2/token",
		Subject:  "developer@company.org",
		Nonce:    "challenge-12345",
		Validity: 30 * time.Second,
		Claims: map[string]any{
			"role": "agent-worker",
		},
	}

	resp, err := SignJWTAssertion(req, priv)
	if err != nil {
		t.Fatalf("SignJWTAssertion failed: %v", err)
	}

	if resp.AssertionType != AssertionTypeJWTBearer {
		t.Errorf("unexpected assertion type: %s", resp.AssertionType)
	}

	// Verify valid token
	claims, err := VerifyJWTAssertion(resp.AssertionToken, &priv.PublicKey, "https://idp.example.com/oauth/v2/token")
	if err != nil {
		t.Fatalf("VerifyJWTAssertion failed: %v", err)
	}

	if claims["sub"] != "developer@company.org" {
		t.Errorf("unexpected sub claim: %v", claims["sub"])
	}
	if claims["jti"] != "challenge-12345" {
		t.Errorf("unexpected jti claim: %v", claims["jti"])
	}
	if claims["role"] != "agent-worker" {
		t.Errorf("unexpected role claim: %v", claims["role"])
	}

	// Test Audience Mismatch
	_, err = VerifyJWTAssertion(resp.AssertionToken, &priv.PublicKey, "https://wrong.audience.com")
	if err == nil {
		t.Error("expected error for audience mismatch, got nil")
	}

	// Test Invalid Signature
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = VerifyJWTAssertion(resp.AssertionToken, &otherKey.PublicKey, "https://idp.example.com/oauth/v2/token")
	if err == nil {
		t.Error("expected error for signature verification with wrong key, got nil")
	}
}

func TestJWTAssertionExpiration(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	// Max validity violation
	reqTooLong := ClientAssertionRequest{
		Audience: "https://idp.example.com",
		Subject:  "agent-1",
		Validity: 10 * time.Minute, // Exceeds MaxValidity (5m)
	}
	_, err := SignJWTAssertion(reqTooLong, priv)
	if err == nil {
		t.Error("expected error for validity exceeding MaxValidity, got nil")
	}
}

func TestSynthesizeWebAuthnAssertion(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	req := ClientAssertionRequest{
		Audience: "https://github.com",
		Subject:  "developer",
		Nonce:    "challenge-fido-999",
	}

	resp, err := SynthesizeWebAuthnAssertion(req, priv)
	if err != nil {
		t.Fatalf("SynthesizeWebAuthnAssertion failed: %v", err)
	}

	if resp.AssertionType != AssertionTypeWebAuthn {
		t.Errorf("unexpected assertion type: %s", resp.AssertionType)
	}
	if len(resp.AssertionToken) == 0 {
		t.Error("empty assertion token")
	}
}

func TestSessionAmortizer_MultiAgentConcurrency(t *testing.T) {
	masterSecret := make([]byte, 32)
	_, _ = rand.Read(masterSecret)

	amortizer := NewSessionAmortizer(masterSecret, 15*time.Minute)

	const numSubagents = 8
	var wg sync.WaitGroup
	wg.Add(numSubagents)

	derivedKeys := make([]*ecdsa.PrivateKey, numSubagents)
	errors := make([]error, numSubagents)

	// Simulate N=8 parallel autonomous subagents deriving keys simultaneously
	for i := 0; i < numSubagents; i++ {
		idx := i
		subagentID := "subagent-worktree-" + string(rune('A'+idx))
		go func() {
			defer wg.Done()
			key, err := amortizer.DeriveSubagentKey(subagentID)
			derivedKeys[idx] = key
			errors[idx] = err
		}()
	}

	wg.Wait()

	for i := 0; i < numSubagents; i++ {
		if errors[i] != nil {
			t.Errorf("subagent %d key derivation failed: %v", i, errors[i])
		}
		if derivedKeys[i] == nil {
			t.Errorf("subagent %d key is nil", i)
		}
	}

	// Verify each subagent received a distinct, unique keypair
	for i := 0; i < numSubagents; i++ {
		for j := i + 1; j < numSubagents; j++ {
			if derivedKeys[i].D.Cmp(derivedKeys[j].D) == 0 {
				t.Errorf("subagents %d and %d received identical keys!", i, j)
			}
		}
	}

	// Verify N=8 HKDF-SHA512 ML-DSA-87 subagent key derivation
	pqcKeys := make([]*mldsa.PrivateKey, numSubagents)
	var wg2 sync.WaitGroup
	wg2.Add(numSubagents)
	for i := 0; i < numSubagents; i++ {
		idx := i
		go func() {
			defer wg2.Done()
			k, err := amortizer.DeriveSubagentMLDSA87Key("pqc-worker-" + string(rune('A'+idx)))
			if err != nil {
				t.Errorf("DeriveSubagentMLDSA87Key(%d): %v", idx, err)
				return
			}
			pqcKeys[idx] = k
		}()
	}
	wg2.Wait()
	for i := 0; i < numSubagents; i++ {
		for j := i + 1; j < numSubagents; j++ {
			if bytes.Equal(pqcKeys[i].PublicKey().Bytes(), pqcKeys[j].PublicKey().Bytes()) {
				t.Errorf("subagents %d and %d received identical ML-DSA-87 keys", i, j)
			}
		}
	}
}

func TestCompositeSecureEnclaveAndMLDSA87Assertion(t *testing.T) {
	enclavePriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqcPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}

	req := ClientAssertionRequest{
		Audience: "https://idp.example.com/oauth/v2/token",
		Subject:  "spiffe://bonjoski.local/agent/worker-01",
		Nonce:    "composite-nonce-99",
		Validity: 60 * time.Second,
	}

	env, err := SignCompositeAssertion(req, enclavePriv, pqcPriv)
	if err != nil {
		t.Fatalf("SignCompositeAssertion: %v", err)
	}
	claims, err := VerifyCompositeAssertion(env, &enclavePriv.PublicKey, pqcPriv.PublicKey(), req.Audience)
	if err != nil {
		t.Fatalf("VerifyCompositeAssertion: %v", err)
	}
	if claims["sub"] != req.Subject {
		t.Fatalf("unexpected subject: %v", claims["sub"])
	}

	// Stripping / tampering ML-DSA-87 outer sig MUST fail closed (strict AND semantics)
	wrongPQC, _ := mldsa.GenerateKey(mldsa.MLDSA87())
	if _, err := VerifyCompositeAssertion(env, &enclavePriv.PublicKey, wrongPQC.PublicKey(), req.Audience); err == nil {
		t.Fatal("expected composite verification to fail closed with wrong ML-DSA-87 key")
	}
	// Wrong hardware Secure Enclave key MUST also fail closed
	wrongSE, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := VerifyCompositeAssertion(env, &wrongSE.PublicKey, pqcPriv.PublicKey(), req.Audience); err == nil {
		t.Fatal("expected composite verification to fail closed with wrong hardware enclave key")
	}

	// JSON round-trip (including ExpiresAt timezone normalization) MUST remain valid
	rawJSON, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal composite envelope: %v", err)
	}
	var roundTripped CompositeAssertionEnvelope
	if err := json.Unmarshal(rawJSON, &roundTripped); err != nil {
		t.Fatalf("unmarshal composite envelope: %v", err)
	}
	roundTripped.HardwareAssertion.ExpiresAt = roundTripped.HardwareAssertion.ExpiresAt.Local()
	if _, err := VerifyCompositeAssertion(&roundTripped, &enclavePriv.PublicKey, pqcPriv.PublicKey(), req.Audience); err != nil {
		t.Fatalf("expected JSON round-tripped composite envelope to verify cleanly: %v", err)
	}
}

func TestCompositeAssertion_RejectsInvalid(t *testing.T) {
	enclavePriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pqcPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	req := ClientAssertionRequest{
		Audience: "https://idp.example.com/oauth/v2/token",
		Subject:  "spiffe://bonjoski.local/agent/worker-02",
		Nonce:    "composite-nonce-100",
		Validity: 60 * time.Second,
	}
	env, err := SignCompositeAssertion(req, enclavePriv, pqcPriv)
	if err != nil {
		t.Fatalf("SignCompositeAssertion: %v", err)
	}

	// Nil enclave public key MUST return error (never panic)
	if _, err := VerifyCompositeAssertion(env, nil, pqcPriv.PublicKey(), req.Audience); err == nil {
		t.Fatal("expected nil enclave public key to return error")
	}
	if _, err := VerifyJWTAssertion(env.HardwareAssertion.AssertionToken, nil, req.Audience); err == nil {
		t.Fatal("expected VerifyJWTAssertion with nil public key to return error")
	}

	// Non-P-256 (e.g. P-384) keys MUST be rejected fail-closed without slice-bounds panic
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignCompositeAssertion(req, p384Priv, pqcPriv); err == nil {
		t.Fatal("expected SignCompositeAssertion to reject P-384 key")
	}
	if _, err := SignJWTAssertion(req, p384Priv); err == nil {
		t.Fatal("expected SignJWTAssertion to reject P-384 key")
	}
	if _, err := SynthesizeWebAuthnAssertion(req, p384Priv); err == nil {
		t.Fatal("expected SynthesizeWebAuthnAssertion to reject P-384 key")
	}
	if _, err := VerifyCompositeAssertion(env, &p384Priv.PublicKey, pqcPriv.PublicKey(), req.Audience); err == nil {
		t.Fatal("expected VerifyCompositeAssertion to reject P-384 key")
	}

	// Tampered PQCKeyID or PQCPublicKey MUST fail closed
	tamperedKID := *env
	tamperedKID.PQCKeyID = "forged-kid"
	if _, err := VerifyCompositeAssertion(&tamperedKID, &enclavePriv.PublicKey, pqcPriv.PublicKey(), req.Audience); err == nil {
		t.Fatal("expected tampered PQCKeyID to fail verification")
	}
	tamperedPub := *env
	tamperedPub.PQCPublicKey = "forged-pub"
	if _, err := VerifyCompositeAssertion(&tamperedPub, &enclavePriv.PublicKey, pqcPriv.PublicKey(), req.Audience); err == nil {
		t.Fatal("expected tampered PQCPublicKey to fail verification")
	}
}
