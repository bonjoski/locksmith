package locksmith

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	masterKeySalt   = "sh.locksmith.masterkey.v3"
	legacyV2KeySalt = "sh.locksmith.masterkey.v2"
)

// deriveMasterKey derives the primary 32-byte AES-256-GCM encryption key bound to
// both the machine hardware ID and the current OS user identity using HKDF-SHA512.
func deriveMasterKey() ([]byte, error) {
	machineID, err := getMachineID()
	if err != nil {
		return nil, fmt.Errorf("failed to get machine id: %w", err)
	}

	userIdentity, err := CurrentUserIdentity()
	if err != nil {
		return nil, fmt.Errorf("failed to get user identity: %w", err)
	}

	return DeriveKeyWithHKDF(machineID, userIdentity)
}

// deriveLegacyMasterKey derives the legacy v1 32-byte master key bound solely to
// the machine hardware ID (SHA-256) for transparent cache auto-migration.
func deriveLegacyMasterKey() ([]byte, error) {
	machineID, err := getMachineID()
	if err != nil {
		return nil, fmt.Errorf("failed to get machine id: %w", err)
	}

	hash := sha256.Sum256([]byte(machineID))
	defer clear(hash[:])
	key := make([]byte, 32)
	copy(key, hash[:])
	return key, nil
}

// DeriveLegacyV2KeyWithHKDF derives the pre-v3.6.0 HKDF-SHA256 cache master key
// strictly for transparent auto-migration of v2 disk cache entries to v3 HKDF-SHA512.
func DeriveLegacyV2KeyWithHKDF(machineID string, user UserIdentity) ([]byte, error) {
	if machineID == "" {
		return nil, fmt.Errorf("machine ID cannot be empty")
	}
	info := fmt.Sprintf("locksmith:cache:v2:uid=%s:user=%s:home=%s", user.UID, user.Username, user.HomeDir)
	kdf := hkdf.New(sha256.New, []byte(machineID), []byte(legacyV2KeySalt), []byte(info))
	key := make([]byte, 32)
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, fmt.Errorf("failed to derive legacy v2 key using HKDF-SHA256: %w", err)
	}
	return key, nil
}

// deriveLegacyMasterKeys returns all historical cache master keys (v2 HKDF-SHA256,
// then v1 SHA-256) in migration preference order.
func deriveLegacyMasterKeys() [][]byte {
	var keys [][]byte
	machineID, err := getMachineID()
	if err != nil {
		return keys
	}
	if userIdentity, uErr := CurrentUserIdentity(); uErr == nil {
		if v2Key, kErr := DeriveLegacyV2KeyWithHKDF(machineID, userIdentity); kErr == nil {
			keys = append(keys, v2Key)
		}
	}
	if v1Key, kErr := deriveLegacyMasterKey(); kErr == nil {
		keys = append(keys, v1Key)
	}
	return keys
}

// DeriveKeyWithHKDF derives a 32-byte AES-256 key bound to both machineID and userIdentity using HKDF-SHA512.
func DeriveKeyWithHKDF(machineID string, user UserIdentity) ([]byte, error) {
	if machineID == "" {
		return nil, fmt.Errorf("machine ID cannot be empty")
	}
	info := fmt.Sprintf("locksmith:cache:v3:uid=%s:user=%s:home=%s", user.UID, user.Username, user.HomeDir)
	kdf := hkdf.New(sha512.New, []byte(machineID), []byte(masterKeySalt), []byte(info))
	key := make([]byte, 32)
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, fmt.Errorf("failed to derive key using HKDF-SHA512: %w", err)
	}
	return key, nil
}
