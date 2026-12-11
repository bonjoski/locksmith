# CNSA 2.0 Sovereign `ML-DSA-87` CA, Composite Secure Enclave Attestation & DSSE

> **Applies to:** `locksmith v3.6.0+` (Go `1.27.4+` native `crypto/mldsa` + `crypto/x509`)  
> **Standards:** NIST FIPS 204 (`ML-DSA-87`), NIST FIPS 180-4 (`SHA-512` / `HMAC-SHA512`), NIST SP 800-56C (`HKDF-SHA512`), NSA CNSA 2.0

---

## Overview

Starting in `v3.6.0`, Locksmith upgrades its sovereign cryptographic primitives to **NSA CNSA 2.0** using Go `1.27.4` standard library cryptography with zero third-party PQC dependencies:

1. **Dual-Root Sovereign CA (`pkg/ca`):**
   - **Post-Quantum Root & Leaf Certificates:** Native FIPS 204 **`ML-DSA-87`** (`x509.MLDSA87`, `2,592 B` public key, `32 B` private seed, validated via `paranoid.CheckMLDSA87PrivateKey` & `paranoid.CheckCertificate`).
   - **Classical Fallback Root & Leaf Certificates:** Upgraded from `P-256` to **NIST `P-384`** (CNSA 1.0 transition curve) for interoperability with legacy clients and system trust stores.
   - **Certificate & Bridge Fingerprints:** Upgraded from `SHA-256` to **`SHA-512`**.
2. **Composite Secure Enclave + `ML-DSA-87` Attestation (`pkg/assertion`):**
   - Apple's hardware Secure Enclave mandates `ECDSA P-256`. Locksmith preserves non-exportable hardware custody while wrapping the inner Secure Enclave assertion in a sovereign **`ML-DSA-87`** outer signature (`SignCompositeAssertion` / `VerifyCompositeAssertion`), enforcing strict **AND-verification** so neither hardware custody nor quantum resistance can be stripped.
   - `SessionAmortizer` derives per-subagent keys for parallel multi-agent sessions (`N=8`) using **`HKDF-SHA512`** (`DeriveSubagentMLDSA87Key` / `DeriveSubagentKey`) with zero extra Touch ID prompts.
3. **Amortized Per-Session `ML-DSA-87` DSSE Receipts (`pkg/locksmith/dsse.go`):**
   - `sign_dsse` and `get_session_pubkey` over the local Unix socket mint one ephemeral **`ML-DSA-87`** leaf key per session (`4,627 B` signature, `2,592 B` public key), enabling end-to-end post-quantum BLPR-v2 receipts with `airlock`, `aegisbox`, and `fabrial`.
4. **Sovereign Internal Digests & MACs:**
   - Disk cache key derivation (`HKDF-SHA512`), authenticated frames (`HMAC-SHA512`), SPIFFE vsock bridge token derivation (`HMAC-SHA512`), step-up biometric attestations (`ML-DSA-87` with `os.OpenRoot` + `O_NOFOLLOW` + `O_EXCL` atomic key storage), and peer executable attestation (`sha512:` with legacy `sha256:` rule compatibility).

---

## Quick Walkthrough

### 1. Initialize a CNSA 2.0 Dual-Root CA (`ML-DSA-87` + `ECDSA P-384`)
```bash
locksmith ca init
locksmith ca status
```

### 2. Issue a Short-Lived Post-Quantum `ML-DSA-87` SPIFFE X.509-SVID
```bash
locksmith ca issue \
  --spiffe "spiffe://bonjoski.local/agent/worker-01" \
  --ttl 15m
```

### 3. Biometric Step-Up Attestation (`ML-DSA-87`)
```bash
TOKEN=$(locksmith step-up --challenge "Approve production deploy" --severity HIGH --raw)
locksmith step-up --verify "$TOKEN" --raw
```

### 4. Composite Hardware Enclave + `ML-DSA-87` Attestation in Go
```go
env, err := assertion.SignCompositeAssertion(req, enclaveP256Key, pqcMLDSA87Key)
claims, err := assertion.VerifyCompositeAssertion(env, &enclaveP256Key.PublicKey, pqcMLDSA87Key.PublicKey(), req.Audience)
// Both the inner hardware Secure Enclave P-256 signature AND the outer ML-DSA-87 signature must verify.
```
