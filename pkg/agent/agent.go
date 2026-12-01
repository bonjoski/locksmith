package agent

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type LocksmithAgent struct {
	ls      *locksmith.Locksmith
	cfg     AgentConfig
	enclave EnclaveProvider
}

func NewLocksmithAgent(ls *locksmith.Locksmith) *LocksmithAgent {
	return &LocksmithAgent{
		ls:      ls,
		enclave: DefaultEnclaveProvider{},
	}
}

// NewLocksmithAgentWithConfig constructs a hardened LocksmithAgent with peer-caller attestation
// and optional Secure Enclave signing (RFC-2026-11-28-72).
func NewLocksmithAgentWithConfig(ls *locksmith.Locksmith, cfg AgentConfig) *LocksmithAgent {
	return &LocksmithAgent{
		ls:      ls,
		cfg:     cfg,
		enclave: DefaultEnclaveProvider{},
	}
}

// SetEnclaveProvider overrides the hardware Secure Enclave provider (primarily for testing).
func (a *LocksmithAgent) SetEnclaveProvider(p EnclaveProvider) {
	if p == nil {
		a.enclave = DefaultEnclaveProvider{}
		return
	}
	a.enclave = p
}

type SSHKeyRecord struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Enclave   bool   `json:"enclave,omitempty"`
	KeyTag    string `json:"key_tag,omitempty"`
}

func getSSHKeysPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".locksmith")
	if err := ensureSecureDir(dir); err != nil {
		return "", err
	}
	keysPath := filepath.Join(dir, "ssh_keys.json")
	if fi, err := os.Lstat(keysPath); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %q is a symlink", ErrSymlinkSocketRefused, keysPath)
	}
	return keysPath, nil
}

func LoadSSHKeyRecords() ([]SSHKeyRecord, error) {
	path, err := getSSHKeysPath()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return []SSHKeyRecord{}, nil
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	var records []SSHKeyRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil, err
	}
	return records, nil
}

func SaveSSHKeyRecords(records []SSHKeyRecord) error {
	path, err := getSSHKeysPath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

func upsertSSHKeyRecord(rec SSHKeyRecord) error {
	records, err := LoadSSHKeyRecords()
	if err != nil {
		return fmt.Errorf("failed to load public key records: %w", err)
	}
	exists := false
	for i, existing := range records {
		if existing.Name == rec.Name {
			records[i] = rec
			exists = true
			break
		}
	}
	if !exists {
		records = append(records, rec)
	}
	if err := SaveSSHKeyRecords(records); err != nil {
		return fmt.Errorf("failed to save public key records: %w", err)
	}
	return nil
}

func validateMigrationInputs(ls *locksmith.Locksmith, keyPath, name string) (string, string, error) {
	if ls == nil {
		return "", "", errors.New("locksmith instance is nil")
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" || strings.ContainsAny(cleanName, "/\\\x00 \t\r\n") {
		return "", "", fmt.Errorf("invalid SSH key name %q", name)
	}
	cleanPath := filepath.Clean(strings.TrimSpace(keyPath))
	if cleanPath == "" || cleanPath == "." {
		return "", "", errors.New("private key path must not be empty")
	}
	fi, err := os.Lstat(cleanPath)
	if err != nil {
		return "", "", fmt.Errorf("failed to stat private key %q: %w", cleanPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", "", fmt.Errorf("%w: refusing to migrate symlinked key %q", ErrSymlinkSocketRefused, cleanPath)
	}
	if !fi.Mode().IsRegular() {
		return "", "", fmt.Errorf("private key path %q is not a regular file", cleanPath)
	}
	return cleanPath, cleanName, nil
}

func parsePrivateKeyForVault(privBytes, passphrase []byte, cleanName string) (pubKeyStr string, vaultBytes []byte, err error) {
	var privKey interface{}
	if len(passphrase) > 0 {
		privKey, err = ssh.ParseRawPrivateKeyWithPassphrase(privBytes, passphrase)
	} else {
		privKey, err = ssh.ParseRawPrivateKey(privBytes)
	}
	if err != nil {
		return "", nil, fmt.Errorf("failed to parse private key: %w", err)
	}
	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return "", nil, errors.New("private key does not support public key derivation")
	}
	pubKey, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		return "", nil, fmt.Errorf("failed to derive public key: %w", err)
	}
	pubKeyStr = string(ssh.MarshalAuthorizedKey(pubKey))

	if len(passphrase) > 0 {
		block, mErr := ssh.MarshalPrivateKey(privKey, cleanName)
		if mErr != nil {
			return "", nil, fmt.Errorf("failed to marshal decrypted private key: %w", mErr)
		}
		vaultBytes = pem.EncodeToMemory(block)
		slice.ExplicitBzero(block.Bytes)
	} else {
		vaultBytes = make([]byte, len(privBytes))
		copy(vaultBytes, privBytes)
	}
	return pubKeyStr, vaultBytes, nil
}

// MigrateKey imports an existing OpenSSH private key (including passphrase-protected keys)
// into Locksmith biometric storage, writes only the public key to ~/.locksmith/ssh_keys.json,
// and optionally overwrites with zeros + unlinks the plaintext private key file when shred=true
// while preserving any accompanying <keyPath>.pub file.
func MigrateKey(ls *locksmith.Locksmith, keyPath, name string, passphrase []byte, shred bool) (*SSHKeyRecord, error) {
	cleanPath, cleanName, err := validateMigrationInputs(ls, keyPath, name)
	if err != nil {
		return nil, err
	}

	privBytes, err := os.ReadFile(cleanPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key file: %w", err)
	}
	defer slice.ExplicitBzero(privBytes)

	pubKeyStr, vaultBytes, err := parsePrivateKeyForVault(privBytes, passphrase, cleanName)
	if err != nil {
		return nil, err
	}
	defer slice.ExplicitBzero(vaultBytes)

	secretName := "ssh/" + cleanName
	forever := time.Now().Add(365 * 24 * time.Hour * 10)
	if err := ls.SetWithBiometrics(secretName, vaultBytes, forever, ls.Options.RequireBiometrics); err != nil {
		return nil, fmt.Errorf("failed to store private key in Locksmith vault: %w", err)
	}

	rec := SSHKeyRecord{
		Name:      cleanName,
		PublicKey: pubKeyStr,
	}
	if err := upsertSSHKeyRecord(rec); err != nil {
		return nil, err
	}

	if shred {
		if !verifySecretStored(ls, secretName) {
			return &rec, fmt.Errorf("read-back verification failed for %q; plaintext key %q was NOT shredded", secretName, cleanPath)
		}
		if err := shredRegularFile(cleanPath); err != nil {
			return &rec, fmt.Errorf("key imported into Locksmith, but shredding %q failed: %w", cleanPath, err)
		}
	}

	return &rec, nil
}

// GenerateVaultKey creates a fresh Ed25519 SSH keypair strictly in RAM, stores the private key
// directly inside Locksmith's biometric vault (zero disk writes), zeroizes all in-memory secret
// buffers, and persists only the public key to ~/.locksmith/ssh_keys.json.
func GenerateVaultKey(ls *locksmith.Locksmith, name string) (*SSHKeyRecord, error) {
	if ls == nil {
		return nil, errors.New("locksmith instance is nil")
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" || strings.ContainsAny(cleanName, "/\\\x00 \t\r\n") {
		return nil, fmt.Errorf("invalid SSH key name %q", name)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate Ed25519 keypair: %w", err)
	}
	defer slice.ExplicitBzero(priv)

	block, err := ssh.MarshalPrivateKey(priv, cleanName)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal Ed25519 private key: %w", err)
	}
	defer slice.ExplicitBzero(block.Bytes)

	pemBytes := pem.EncodeToMemory(block)
	defer slice.ExplicitBzero(pemBytes)

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("failed to derive SSH public key: %w", err)
	}

	secretName := "ssh/" + cleanName
	forever := time.Now().Add(365 * 24 * time.Hour * 10)
	if err := ls.SetWithBiometrics(secretName, pemBytes, forever, ls.Options.RequireBiometrics); err != nil {
		return nil, fmt.Errorf("failed to store Ed25519 key in Locksmith vault: %w", err)
	}

	rec := SSHKeyRecord{
		Name:      cleanName,
		PublicKey: string(ssh.MarshalAuthorizedKey(sshPub)),
		Enclave:   false,
	}
	if err := upsertSSHKeyRecord(rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func verifySecretStored(ls *locksmith.Locksmith, secretName string) bool {
	if keys, err := ls.ListKeyNames(); err == nil {
		for _, k := range keys {
			if k == secretName {
				return true
			}
		}
	}
	if ls.Cache != nil {
		if sec, err := ls.Cache.Get(secretName); err == nil && sec != nil {
			return true
		}
	}
	return false
}

// shredRegularFile overwrites a regular file in-place with zeros, syncs to storage, and unlinks it.
func shredRegularFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: refusing to shred non-regular file %q", ErrSymlinkSocketRefused, path)
	}

	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}

	size := fi.Size()
	if size > 0 {
		zeros := make([]byte, 4096)
		remaining := size
		for remaining > 0 {
			chunk := int64(len(zeros))
			if remaining < chunk {
				chunk = remaining
			}
			if _, wErr := f.Write(zeros[:chunk]); wErr != nil {
				_ = f.Close()
				return wErr
			}
			remaining -= chunk
		}
		_ = f.Sync()
	}
	if cErr := f.Close(); cErr != nil {
		return cErr
	}
	return os.Remove(path)
}

func (a *LocksmithAgent) List() ([]*agent.Key, error) {
	records, err := LoadSSHKeyRecords()
	if err != nil {
		return nil, err
	}
	var keys []*agent.Key
	for _, record := range records {
		pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(record.PublicKey))
		if err != nil {
			continue
		}
		keys = append(keys, &agent.Key{
			Format:  pubKey.Type(),
			Blob:    pubKey.Marshal(),
			Comment: record.Name,
		})
	}
	return keys, nil
}

func (a *LocksmithAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	records, err := LoadSSHKeyRecords()
	if err != nil {
		return nil, err
	}

	var matched *SSHKeyRecord
	keyMarshal := key.Marshal()
	for i := range records {
		pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(records[i].PublicKey))
		if err != nil {
			continue
		}
		if bytes.Equal(pubKey.Marshal(), keyMarshal) {
			matched = &records[i]
			break
		}
	}

	if matched == nil {
		return nil, fmt.Errorf("key not found in locksmith agent")
	}

	// Hardware Secure Enclave path: private key material never enters Go heap RAM.
	if matched.Enclave {
		tag := matched.KeyTag
		if tag == "" {
			tag = EnclaveKeyTag(matched.Name)
		}
		return signWithEnclave(a.enclave, tag, data)
	}

	// Fetch private key from Locksmith (triggers amortized biometrics)
	secretName := "ssh/" + matched.Name
	privBytes, err := a.ls.Get(secretName)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve key from keychain: %w", err)
	}
	defer slice.ExplicitBzero(privBytes)

	privKey, err := ssh.ParseRawPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	signer, err := ssh.NewSignerFromKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create signer: %w", err)
	}

	return signer.Sign(rand.Reader, data)
}

func (a *LocksmithAgent) Serve(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			if a.cfg.RequirePeerAuth {
				if _, authErr := a.VerifyPeer(c); authErr != nil {
					return
				}
			}
			_ = agent.ServeAgent(a, c)
		}(conn)
	}
}

func (a *LocksmithAgent) Add(key agent.AddedKey) error {
	return errors.New("adding keys via ssh-add is disabled for security; use 'locksmith agent add' or 'locksmith agent migrate'")
}

func (a *LocksmithAgent) Remove(key ssh.PublicKey) error {
	return errors.New("removing keys via agent is disabled; use 'locksmith delete ssh/<name>'")
}

func (a *LocksmithAgent) RemoveAll() error {
	return errors.New("removing keys via agent is disabled")
}

func (a *LocksmithAgent) Lock(passphrase []byte) error {
	return errors.New("agent locking not supported")
}

func (a *LocksmithAgent) Unlock(passphrase []byte) error {
	return errors.New("agent unlocking not supported")
}

type lazySigner struct {
	agent  *LocksmithAgent
	pubKey ssh.PublicKey
}

func (s *lazySigner) PublicKey() ssh.PublicKey {
	return s.pubKey
}

func (s *lazySigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.agent.Sign(s.pubKey, data)
}

func (a *LocksmithAgent) Signers() ([]ssh.Signer, error) {
	keys, err := a.List()
	if err != nil {
		return nil, err
	}
	var signers []ssh.Signer
	for _, key := range keys {
		pubKey, err := ssh.ParsePublicKey(key.Blob)
		if err != nil {
			continue
		}
		signers = append(signers, &lazySigner{
			agent:  a,
			pubKey: pubKey,
		})
	}
	return signers, nil
}
