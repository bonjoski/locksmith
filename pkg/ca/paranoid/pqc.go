package paranoid

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
)

const (
	// MLDSA65PublicKeySize is the exact NIST FIPS 204 ML-DSA-65 public key length (rho + t1).
	MLDSA65PublicKeySize = 1952
	// MLDSA65PrivateKeySize is the exact NIST FIPS 204 ML-DSA-65 expanded private key length.
	MLDSA65PrivateKeySize = 4032
	// MLDSA65SeedSize is the NIST FIPS 204 ML-DSA-65 private key seed length (xi).
	MLDSA65SeedSize = 32

	// MLDSA87PublicKeySize is the exact NIST FIPS 204 ML-DSA-87 public key length (rho + t1).
	MLDSA87PublicKeySize = 2592
	// MLDSA87PrivateKeySize is the exact NIST FIPS 204 ML-DSA-87 expanded private key length.
	MLDSA87PrivateKeySize = 4896
	// MLDSA87SeedSize is the NIST FIPS 204 ML-DSA-87 private key seed length (xi).
	MLDSA87SeedSize = 32
)

// CheckMLDSA87PublicKey validates that a raw ML-DSA-87 public key adheres strictly
// to NIST FIPS 204 byte length and structural non-triviality invariants.
func CheckMLDSA87PublicKey(rawKey []byte) error {
	if len(rawKey) != MLDSA87PublicKeySize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidMLDSALength, MLDSA87PublicKeySize, len(rawKey))
	}

	if isAllZero(rawKey) || isTrivialPattern(rawKey) {
		return fmt.Errorf("%w: public key vector is zeroed or trivial", ErrCryptographicAnomaly)
	}

	return nil
}

// CheckMLDSA87PrivateKey validates that an ML-DSA-87 private key adheres strictly
// to NIST FIPS 204, supporting either the canonical 32-byte seed or the 4896-byte expanded format.
func CheckMLDSA87PrivateKey(rawKey []byte) error {
	if len(rawKey) != MLDSA87SeedSize && len(rawKey) != MLDSA87PrivateKeySize {
		return fmt.Errorf("%w: expected %d (seed) or %d (expanded) bytes, got %d", ErrInvalidMLDSALength, MLDSA87SeedSize, MLDSA87PrivateKeySize, len(rawKey))
	}

	if isAllZero(rawKey) || isTrivialPattern(rawKey) {
		return fmt.Errorf("%w: private key vector is zeroed or trivial", ErrCryptographicAnomaly)
	}

	return nil
}

// CheckMLDSA87SPKI parses an X.509 SubjectPublicKeyInfo structure containing an ML-DSA-87 key
// and validates the enclosed public key bits.
func CheckMLDSA87SPKI(spkiBytes []byte) error {
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spkiBytes, &spki); err != nil {
		if len(spkiBytes) == MLDSA87PublicKeySize {
			return CheckMLDSA87PublicKey(spkiBytes)
		}
		return errors.Join(ErrInvalidMLDSALength, err)
	}

	rawKey := spki.PublicKey.RightAlign()
	if len(rawKey) != MLDSA87PublicKeySize {
		return fmt.Errorf("%w: SPKI bit string is %d bytes, expected %d", ErrInvalidMLDSALength, len(rawKey), MLDSA87PublicKeySize)
	}

	return CheckMLDSA87PublicKey(rawKey)
}

// CheckMLDSA65PublicKey validates a legacy ML-DSA-65 public key length and non-triviality.
func CheckMLDSA65PublicKey(rawKey []byte) error {
	if len(rawKey) != MLDSA65PublicKeySize {
		return fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidMLDSALength, MLDSA65PublicKeySize, len(rawKey))
	}

	if isAllZero(rawKey) || isTrivialPattern(rawKey) {
		return fmt.Errorf("%w: public key vector is zeroed or trivial", ErrCryptographicAnomaly)
	}

	return nil
}

// CheckMLDSA65PrivateKey validates a legacy ML-DSA-65 private key (32-byte seed or 4032-byte expanded).
func CheckMLDSA65PrivateKey(rawKey []byte) error {
	if len(rawKey) != MLDSA65SeedSize && len(rawKey) != MLDSA65PrivateKeySize {
		return fmt.Errorf("%w: expected %d (seed) or %d (expanded) bytes, got %d", ErrInvalidMLDSALength, MLDSA65SeedSize, MLDSA65PrivateKeySize, len(rawKey))
	}

	if isAllZero(rawKey) || isTrivialPattern(rawKey) {
		return fmt.Errorf("%w: private key vector is zeroed or trivial", ErrCryptographicAnomaly)
	}

	return nil
}

// CheckMLDSA65SPKI parses an X.509 SubjectPublicKeyInfo structure containing a legacy ML-DSA-65 key.
func CheckMLDSA65SPKI(spkiBytes []byte) error {
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spkiBytes, &spki); err != nil {
		if len(spkiBytes) == MLDSA65PublicKeySize {
			return CheckMLDSA65PublicKey(spkiBytes)
		}
		return errors.Join(ErrInvalidMLDSALength, err)
	}

	rawKey := spki.PublicKey.RightAlign()
	if len(rawKey) != MLDSA65PublicKeySize {
		return fmt.Errorf("%w: SPKI bit string is %d bytes, expected %d", ErrInvalidMLDSALength, len(rawKey), MLDSA65PublicKeySize)
	}

	return CheckMLDSA65PublicKey(rawKey)
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func isTrivialPattern(b []byte) bool {
	if len(b) < 16 {
		return false
	}
	first := b[0]
	allSame := true
	for _, v := range b {
		if v != first {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}

	// Check 0x01, 0x02, 0x03 incremental fill
	isIncremental := true
	for i := 1; i < len(b); i++ {
		if b[i] != b[i-1]+1 {
			isIncremental = false
			break
		}
	}
	if isIncremental {
		return true
	}

	// Check repeating 4-byte pattern across entire key
	pattern := b[:4]
	return bytes.Equal(bytes.Repeat(pattern, len(b)/4), b[:(len(b)/4)*4])
}
