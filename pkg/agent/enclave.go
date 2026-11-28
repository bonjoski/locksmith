package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/native"
	"golang.org/x/crypto/ssh"
)

// EnclaveProvider abstracts hardware-backed non-exportable P-256 key generation and signing.
type EnclaveProvider interface {
	GenerateP256(tag string, requireBiometrics bool) (uncompressedPubKey []byte, err error)
	SignP256(tag string, data []byte) (asn1Sig []byte, err error)
	DeleteP256(tag string) error
}

// DefaultEnclaveProvider delegates directly to macOS Apple Secure Enclave via pkg/native.
type DefaultEnclaveProvider struct{}

func (DefaultEnclaveProvider) GenerateP256(tag string, requireBiometrics bool) ([]byte, error) {
	return native.EnclaveGenerateP256(tag, requireBiometrics)
}

func (DefaultEnclaveProvider) SignP256(tag string, data []byte) ([]byte, error) {
	return native.EnclaveSignP256(tag, data)
}

func (DefaultEnclaveProvider) DeleteP256(tag string) error {
	return native.EnclaveDeleteP256(tag)
}

// EnclaveKeyTag returns the canonical application tag stored in the Secure Enclave keychain.
func EnclaveKeyTag(name string) string {
	return "sh.locksmith.v2.ssh.enclave." + strings.TrimSpace(name)
}

// ParseUncompressedP256PublicKey converts X9.62 uncompressed bytes (0x04 || X(32) || Y(32))
// into an ssh.PublicKey of type ecdsa-sha2-nistp256.
func ParseUncompressedP256PublicKey(uncompressed []byte) (ssh.PublicKey, error) {
	if len(uncompressed) != 65 || uncompressed[0] != 0x04 {
		return nil, fmt.Errorf("enclave: invalid uncompressed P-256 public key length=%d", len(uncompressed))
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(uncompressed[1:33])
	y := new(big.Int).SetBytes(uncompressed[33:65])
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("enclave: public key point is not on P-256 curve")
	}
	ecPub := &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}
	return ssh.NewPublicKey(ecPub)
}

// GenerateEnclaveKey creates a non-exportable hardware P-256 SSH key inside the Secure Enclave
// and records only its public key and key tag in ~/.locksmith/ssh_keys.json.
func GenerateEnclaveKey(name string, requireBiometrics bool, provider EnclaveProvider) (*SSHKeyRecord, error) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" || strings.ContainsAny(cleanName, "/\\\x00 \t\r\n") {
		return nil, fmt.Errorf("enclave: invalid SSH key name %q", name)
	}
	if provider == nil {
		provider = DefaultEnclaveProvider{}
	}

	tag := EnclaveKeyTag(cleanName)
	uncompressedPub, err := provider.GenerateP256(tag, requireBiometrics)
	if err != nil {
		return nil, err
	}

	sshPub, err := ParseUncompressedP256PublicKey(uncompressedPub)
	if err != nil {
		_ = provider.DeleteP256(tag)
		return nil, err
	}

	rec := SSHKeyRecord{
		Name:      cleanName,
		PublicKey: string(ssh.MarshalAuthorizedKey(sshPub)),
		Enclave:   true,
		KeyTag:    tag,
	}

	if err := upsertSSHKeyRecord(rec); err != nil {
		_ = provider.DeleteP256(tag)
		return nil, err
	}
	return &rec, nil
}

type asn1ECDSASignature struct {
	R, S *big.Int
}

type sshECDSASignatureBlob struct {
	R, S *big.Int
}

func signWithEnclave(provider EnclaveProvider, keyTag string, data []byte) (*ssh.Signature, error) {
	if provider == nil {
		provider = DefaultEnclaveProvider{}
	}
	asn1Sig, err := provider.SignP256(keyTag, data)
	if err != nil {
		return nil, fmt.Errorf("enclave signing failed: %w", err)
	}
	defer func() {
		for i := range asn1Sig {
			asn1Sig[i] = 0
		}
	}()
	var parsed asn1ECDSASignature
	if _, err := asn1.Unmarshal(asn1Sig, &parsed); err != nil {
		return nil, fmt.Errorf("enclave returned invalid ASN.1 ECDSA signature: %w", err)
	}
	if parsed.R == nil || parsed.S == nil {
		return nil, errors.New("enclave signature missing R or S component")
	}
	return &ssh.Signature{
		Format: ssh.KeyAlgoECDSA256,
		Blob:   ssh.Marshal(sshECDSASignatureBlob{R: parsed.R, S: parsed.S}),
	}, nil
}
