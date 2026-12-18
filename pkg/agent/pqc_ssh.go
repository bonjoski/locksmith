package agent

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// KeyTypeEnclave selects a non-exportable hardware Secure Enclave P-256 SSH key.
	KeyTypeEnclave = "enclave"
	// KeyTypeEd25519 selects a vault-custodied ssh-ed25519 key.
	KeyTypeEd25519 = "ed25519"
	// KeyTypeMLDSA44Ed25519 selects an opt-in OpenSSH 10.6+ composite ssh-mldsa44-ed25519 key.
	KeyTypeMLDSA44Ed25519 = "mldsa44-ed25519" //gitleaks:allow
)

// PreferredKeyExchanges returns supported SSH key exchange algorithms from
// golang.org/x/crypto/ssh (>= v0.62.0) and fails closed if hybrid PQ KEX
// mlkem768x25519-sha256 is not the first preference.
func PreferredKeyExchanges() ([]string, error) {
	kex := slices.Clone(ssh.SupportedAlgorithms().KeyExchanges)
	if len(kex) == 0 || kex[0] != ssh.KeyExchangeMLKEM768X25519 {
		return nil, fmt.Errorf("ssh: expected %s as primary key exchange algorithm", ssh.KeyExchangeMLKEM768X25519)
	}
	return kex, nil
}

// PreferredHostKeyAlgorithms returns supported host key algorithms. When
// preferComposite is true, ssh-mldsa44-ed25519 is promoted to the front while
// preserving fallback algorithms for legacy peers.
func PreferredHostKeyAlgorithms(preferComposite bool) ([]string, error) {
	algos := slices.Clone(ssh.SupportedAlgorithms().HostKeys)
	if !preferComposite {
		return algos, nil
	}
	idx := slices.Index(algos, ssh.KeyAlgoMLDSA44Ed25519)
	if idx < 0 {
		return nil, fmt.Errorf("ssh: %s host key algorithm unavailable in current runtime: %w", ssh.KeyAlgoMLDSA44Ed25519, errors.ErrUnsupported)
	}
	out := make([]string, 0, len(algos))
	out = append(out, ssh.KeyAlgoMLDSA44Ed25519)
	out = append(out, algos[:idx]...)
	out = append(out, algos[idx+1:]...)
	return out, nil
}

// NewSSHClientConfig builds an ssh.ClientConfig pinned to hostKey via
// ssh.FixedHostKey (preserving compatibility with legacy peers), enforcing
// mlkem768x25519-sha256 as the primary key exchange, and optionally preferring
// composite ssh-mldsa44-ed25519 host keys when preferCompositeHostKey is true.
// Note: when preferCompositeHostKey is true and hostKey is a legacy ssh-ed25519
// key, a dual-key server offering ssh-mldsa44-ed25519 fails closed at
// ssh.FixedHostKey; callers pinning legacy keys against dual-key servers should
// pass preferCompositeHostKey=false.
func NewSSHClientConfig(user string, auth []ssh.AuthMethod, hostKey ssh.PublicKey, preferCompositeHostKey bool) (*ssh.ClientConfig, error) {
	if hostKey == nil {
		return nil, errors.New("ssh: host key must not be nil")
	}
	kex, err := PreferredKeyExchanges()
	if err != nil {
		return nil, err
	}
	hostKeyAlgos, err := PreferredHostKeyAlgorithms(preferCompositeHostKey)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:              user,
		Auth:              auth,
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
		HostKeyAlgorithms: hostKeyAlgos,
		Timeout:           15 * time.Second,
		Config: ssh.Config{
			KeyExchanges: kex,
		},
	}, nil
}
