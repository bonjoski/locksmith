package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	cryptoRand "crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/protocol"
	"golang.org/x/crypto/ssh"
	sshAgent "golang.org/x/crypto/ssh/agent"
)

type errorMockAgentBackend struct {
	err error
}

func (m *errorMockAgentBackend) Set(service, account string, data []byte, requireBiometrics bool) error {
	return m.err
}

func (m *errorMockAgentBackend) Get(service, account string, useBiometrics bool, prompt string) ([]byte, error) {
	return nil, m.err
}

func (m *errorMockAgentBackend) Delete(service, account string, useBiometrics bool, prompt string) error {
	return m.err
}

func (m *errorMockAgentBackend) List(service string, useBiometrics bool, prompt string) ([]string, error) {
	return nil, m.err
}

// TestAdversarial_LCK09_AssuanPercentEncodingBlocksCommandInjection verifies that
// Assuan SETDESC, SETPROMPT, D (data), and ERR lines percent-encode '%', '\r', '\n',
// and '\x00' so untrusted prompts/passphrases/errors cannot inject Assuan commands.
func TestAdversarial_LCK09_AssuanPercentEncodingBlocksCommandInjection(t *testing.T) {
	payload := "Key 100%\r\nGETPIN\nD injected\x00tail"

	encoded := AssuanPercentEncode(payload)
	if strings.ContainsAny(encoded, "\r\n\x00") {
		t.Fatalf("CRITICAL (LCK-09): AssuanPercentEncode left raw control characters: %q", encoded)
	}
	const want = "Key 100%25%0D%0AGETPIN%0AD injected%00tail"
	if encoded != want {
		t.Fatalf("AssuanPercentEncode mismatch: got %q, want %q", encoded, want)
	}

	descLine := FormatAssuanSetDesc("Unlock %s\r\nBYE")
	if descLine != "SETDESC Unlock %25s%0D%0ABYE" {
		t.Fatalf("unexpected FormatAssuanSetDesc output: %q", descLine)
	}

	promptLine := FormatAssuanSetPrompt("PIN:\r\nD pwned")
	if promptLine != "SETPROMPT PIN:%0D%0AD pwned" {
		t.Fatalf("unexpected FormatAssuanSetPrompt output: %q", promptLine)
	}

	// End-to-end RunPinentryWithIO check with multiline/percent passphrase and RequireBiometrics preservation.
	t.Setenv("LOCKSMITH_AUDIT_PATH", t.TempDir()+"/audit.jsonl")

	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	secBytes, err := json.Marshal(locksmith.Secret{
		Value:     []byte("pass%phrase\r\nOK\nERR 1 injected"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("marshal secret: %v", err)
	}
	mb.secrets["gpg/passphrase"] = secBytes

	ls := &locksmith.Locksmith{
		Service: "test-pinentry",
		Backend: mb,
		Cache:   mc,
		Options: locksmith.Options{RequireBiometrics: true},
	}

	var out bytes.Buffer
	if err := RunPinentryWithIO(strings.NewReader("SETDESC Key\r\nSETPROMPT PIN:\nGETPIN\nBYE\n"), &out, ls); err != nil {
		t.Fatalf("RunPinentryWithIO failed: %v", err)
	}

	if !ls.Options.RequireBiometrics {
		t.Fatal("CRITICAL: RunPinentryWithIO mutated ls.Options.RequireBiometrics")
	}

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	for _, line := range lines {
		if strings.ContainsAny(line, "\r\x00") {
			t.Fatalf("CRITICAL (LCK-09): raw CR/NUL emitted in Assuan stream: %q", line)
		}
		if line == "ERR 1 injected" {
			t.Fatalf("CRITICAL (LCK-09): unescaped newline in passphrase injected Assuan frame: %q", out.String())
		}
	}
	if !strings.Contains(out.String(), "D pass%25phrase%0D%0AOK%0AERR 1 injected\n") {
		t.Fatalf("expected percent-encoded Assuan D frame, got: %q", out.String())
	}

	// Error frame injection check when backend returns multiline error message.
	lsErr := &locksmith.Locksmith{
		Service: "test-pinentry-err",
		Backend: &errorMockAgentBackend{err: errors.New("vault locked\r\nD forged-pin\nOK")},
		Cache:   &mockAgentCache{secrets: make(map[string]locksmith.Secret)},
	}
	var errOut bytes.Buffer
	if err := RunPinentryWithIO(strings.NewReader("GETPIN\nBYE\n"), &errOut, lsErr); err != nil {
		t.Fatalf("RunPinentryWithIO error session failed: %v", err)
	}
	if strings.Contains(errOut.String(), "\nD forged-pin") {
		t.Fatalf("CRITICAL (LCK-09): backend error injected forged Assuan D line: %q", errOut.String())
	}
}

// --- RFC-2026-11-28-72 Hardened SSH Agent, Enclave Custody & Multi-Key Pinentry Adversarial Tests ---

type mockEnclaveProvider struct {
	keys     map[string]*ecdsa.PrivateKey
	signHits int
}

func (m *mockEnclaveProvider) GenerateP256(tag string, _ bool) ([]byte, error) {
	if m.keys == nil {
		m.keys = make(map[string]*ecdsa.PrivateKey)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), cryptoRand.Reader)
	if err != nil {
		return nil, err
	}
	m.keys[tag] = priv
	// Uncompressed X9.62 point: 0x04 || X(32) || Y(32)
	buf := make([]byte, 65)
	buf[0] = 0x04
	priv.PublicKey.X.FillBytes(buf[1:33])
	priv.PublicKey.Y.FillBytes(buf[33:65])
	return buf, nil
}

func (m *mockEnclaveProvider) SignP256(tag string, data []byte) ([]byte, error) {
	priv, ok := m.keys[tag]
	if !ok {
		return nil, errors.New("enclave key not found")
	}
	m.signHits++
	sum := sha256.Sum256(data)
	return ecdsa.SignASN1(cryptoRand.Reader, priv, sum[:])
}

func (m *mockEnclaveProvider) DeleteP256(tag string) error {
	delete(m.keys, tag)
	return nil
}

func shortUnixSocketTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ls-ag-*")
	if err != nil {
		t.Fatalf("create short tmp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestAdversarial_RFC72_Socket0600AndSymlinkRefusal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket permission and symlink test skipped on windows")
	}

	tmpDir := shortUnixSocketTempDir(t)
	// 1. Pre-planted symlink at socket path MUST be refused fail-closed
	victim := filepath.Join(tmpDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("DO_NOT_TOUCH"), 0600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symlinkSock := filepath.Join(tmpDir, "ssh-agent.sock")
	if err := os.Symlink(victim, symlinkSock); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := ListenSecureUnixSocket(symlinkSock); !errors.Is(err, ErrSymlinkSocketRefused) {
		t.Fatalf("FAIL-OPEN: expected ErrSymlinkSocketRefused for symlinked socket path, got %v", err)
	}
	gotVictim, _ := os.ReadFile(victim)
	if string(gotVictim) != "DO_NOT_TOUCH" {
		t.Fatalf("SECURITY BREACH: symlink victim modified")
	}

	// 2. Pre-planted symlink at parent directory MUST be refused fail-closed
	realDir := filepath.Join(tmpDir, "realdir")
	_ = os.MkdirAll(realDir, 0700)
	symlinkParent := filepath.Join(tmpDir, "linkdir")
	if err := os.Symlink(realDir, symlinkParent); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := ListenSecureUnixSocket(filepath.Join(symlinkParent, "ssh-agent.sock")); !errors.Is(err, ErrSymlinkSocketRefused) {
		t.Fatalf("FAIL-OPEN: expected ErrSymlinkSocketRefused for symlinked parent dir, got %v", err)
	}

	// 3. Valid socket creation enforces 0700 parent dir and 0600 socket permissions
	validDir := filepath.Join(tmpDir, "locksmith-dir")
	validSock := filepath.Join(validDir, "ssh-agent.sock")
	ln, err := ListenSecureUnixSocket(validSock)
	if err != nil {
		t.Fatalf("ListenSecureUnixSocket failed: %v", err)
	}
	defer ln.Close()

	dirInfo, err := os.Stat(validDir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700 directory mode, got %04o", dirInfo.Mode().Perm())
	}

	sockInfo, err := os.Lstat(validSock)
	if err != nil {
		t.Fatalf("lstat sock: %v", err)
	}
	if sockInfo.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 socket mode, got %04o", sockInfo.Mode().Perm())
	}
}

func TestAdversarial_RFC72_PeerCallerAttestationBlocksRogueBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket peer attestation test skipped on windows")
	}

	tmpDir := shortUnixSocketTempDir(t)
	t.Setenv("HOME", tmpDir)
	_, privKeyBytes, pubKeyStr := generateTestKeypair(t)
	if err := SaveSSHKeyRecords([]SSHKeyRecord{{Name: "prod", PublicKey: pubKeyStr}}); err != nil {
		t.Fatalf("SaveSSHKeyRecords: %v", err)
	}
	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	secRaw, _ := json.Marshal(locksmith.Secret{Value: privKeyBytes, CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
	mb.secrets["ssh/prod"] = secRaw
	ls := locksmith.NewWithCache(&mockAgentCache{secrets: make(map[string]locksmith.Secret)})
	ls.Backend = mb

	sockPath := filepath.Join(tmpDir, "agent.sock")
	ln, err := ListenSecureUnixSocket(sockPath)
	if err != nil {
		t.Fatalf("ListenSecureUnixSocket: %v", err)
	}
	defer ln.Close()

	// Case A: Rogue caller (/usr/bin/python3) rejected fail-closed
	rogueAgent := NewLocksmithAgentWithConfig(ls, AgentConfig{
		SocketPath:      sockPath,
		AllowedCallers:  []string{"/usr/bin/ssh", "/opt/homebrew/bin/ssh"},
		RequirePeerAuth: true,
		PeerInfoFunc: func(_ net.Conn) (*protocol.PeerCredentials, error) {
			return &protocol.PeerCredentials{
				PID:     4242,
				UID:     uint32(os.Getuid()),
				ExePath: "/usr/bin/python3",
			}, nil
		},
	})
	go func() { _ = rogueAgent.Serve(ln) }()

	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	client := sshAgent.NewClient(conn)
	if keys, err := client.List(); err == nil || len(keys) > 0 {
		t.Fatalf("FAIL-OPEN: unauthorized caller /usr/bin/python3 was allowed to list SSH keys: keys=%v err=%v", keys, err)
	}

	// Case B: Authorized caller (/usr/bin/ssh) succeeds cleanly
	sockPath2 := filepath.Join(tmpDir, "agent-ok.sock")
	ln2, err := ListenSecureUnixSocket(sockPath2)
	if err != nil {
		t.Fatalf("ListenSecureUnixSocket 2: %v", err)
	}
	defer ln2.Close()

	okAgent := NewLocksmithAgentWithConfig(ls, AgentConfig{
		SocketPath:      sockPath2,
		AllowedCallers:  []string{"/usr/bin/ssh"},
		RequirePeerAuth: true,
		PeerInfoFunc: func(_ net.Conn) (*protocol.PeerCredentials, error) {
			return &protocol.PeerCredentials{
				PID:     4243,
				UID:     uint32(os.Getuid()),
				ExePath: "/usr/bin/ssh",
			}, nil
		},
	})
	go func() { _ = okAgent.Serve(ln2) }()

	conn2, err := net.Dial("unix", sockPath2)
	if err != nil {
		t.Fatalf("dial unix 2: %v", err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(2 * time.Second))
	client2 := sshAgent.NewClient(conn2)
	keys, err := client2.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "prod" {
		t.Fatalf("expected authorized /usr/bin/ssh caller to list 1 key, got keys=%v err=%v", keys, err)
	}
}

func writeEncryptedTestSSHKey(t *testing.T, home string, passphrase []byte) (ssh.PublicKey, string, string, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(cryptoRand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "migrated", passphrase)
	if err != nil {
		t.Fatalf("marshal encrypted key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("new pub key: %v", err)
	}

	sshDir := filepath.Join(home, ".ssh")
	_ = os.MkdirAll(sshDir, 0700)
	privPath := filepath.Join(sshDir, "id_ed25519_work")
	pubPath := privPath + ".pub"
	pubLine := string(ssh.MarshalAuthorizedKey(sshPub))
	if err := os.WriteFile(privPath, pem.EncodeToMemory(encBlock), 0600); err != nil {
		t.Fatalf("write priv key: %v", err)
	}
	if err := os.WriteFile(pubPath, []byte(pubLine), 0644); err != nil {
		t.Fatalf("write pub key: %v", err)
	}
	return sshPub, privPath, pubPath, pubLine
}

func TestAdversarial_RFC72_MigrateKeyPassphraseAndShredPreservesPub(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	passphrase := []byte("correct-horse-battery-staple")
	sshPub, privPath, pubPath, pubLine := writeEncryptedTestSSHKey(t, tmpDir, passphrase)

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	// Wrong passphrase MUST fail closed and NOT shred the disk key
	if _, err := MigrateKey(ls, privPath, "work", []byte("wrong-pass"), true); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}
	if _, err := os.Stat(privPath); err != nil {
		t.Fatalf("private key should not be shredded on failed decrypt: %v", err)
	}

	// Correct passphrase imports into vault, shreds private key, and preserves .pub
	rec, err := MigrateKey(ls, privPath, "work", passphrase, true)
	if err != nil {
		t.Fatalf("MigrateKey failed: %v", err)
	}
	if rec.Name != "work" || !strings.HasPrefix(rec.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected SSHKeyRecord: %+v", rec)
	}
	if _, err := os.Stat(privPath); !os.IsNotExist(err) {
		t.Fatalf("expected plaintext private key %s to be shredded and unlinked", privPath)
	}
	if gotPub, err := os.ReadFile(pubPath); err != nil || string(gotPub) != pubLine {
		t.Fatalf("expected .pub file to be preserved intact, got err=%v", err)
	}

	// Verify migrated key signs cleanly via LocksmithAgent
	ag := NewLocksmithAgent(ls)
	sig, err := ag.Sign(sshPub, []byte("git-commit-payload"))
	if err != nil {
		t.Fatalf("agent.Sign after migration failed: %v", err)
	}
	if err := sshPub.Verify([]byte("git-commit-payload"), sig); err != nil {
		t.Fatalf("signature verify failed: %v", err)
	}
}

func TestAdversarial_RFC72_SecureEnclaveSigningZeroHeapPrivateKey(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	mockEnclave := &mockEnclaveProvider{}
	rec, err := GenerateEnclaveKey("enclave-corp", true, mockEnclave)
	if err != nil {
		t.Fatalf("GenerateEnclaveKey failed: %v", err)
	}
	if !rec.Enclave || rec.KeyTag == "" || !strings.HasPrefix(rec.PublicKey, "ecdsa-sha2-nistp256 ") {
		t.Fatalf("unexpected enclave record: %+v", rec)
	}

	// Locksmith vault backend has ZERO ssh/ secrets — proves Sign() never loads private key into Go heap
	ls := locksmith.NewWithCache(&mockAgentCache{secrets: make(map[string]locksmith.Secret)})
	ls.Backend = &errorMockAgentBackend{err: errors.New("backend must not be touched for enclave key")}

	ag := NewLocksmithAgent(ls)
	ag.SetEnclaveProvider(mockEnclave)

	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rec.PublicKey))
	if err != nil {
		t.Fatalf("parse pubkey: %v", err)
	}
	payload := []byte("ssh-handshake-challenge")
	sig, err := ag.Sign(pubKey, payload)
	if err != nil {
		t.Fatalf("enclave Sign failed: %v", err)
	}
	if mockEnclave.signHits != 1 {
		t.Fatalf("expected 1 Secure Enclave sign invocation, got %d", mockEnclave.signHits)
	}
	if err := pubKey.Verify(payload, sig); err != nil {
		t.Fatalf("enclave SSH signature verification failed: %v", err)
	}
}

func TestAdversarial_RFC72_PinentrySetKeyInfoAndFallback(t *testing.T) {
	t.Setenv("LOCKSMITH_AUDIT_PATH", filepath.Join(t.TempDir(), "audit.jsonl"))

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	store := func(k, v string) {
		b, _ := json.Marshal(locksmith.Secret{Value: []byte(v), CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
		mb.secrets[k] = b
	}
	store("gpg/key/ABCDEF0123456789", "keygrip-specific-pin")
	store("gpg/passphrase", "default-fallback-pin")

	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	var out bytes.Buffer
	script := "SETKEYINFO n/ABCDEF0123456789\nGETPIN\nSETKEYINFO n/UNKNOWNKEYGRIP\nGETPIN\nSETKEYINFO ../../evil\nGETPIN\nBYE\n"
	if err := RunPinentryWithIO(strings.NewReader(script), &out, ls); err != nil {
		t.Fatalf("RunPinentryWithIO failed: %v", err)
	}

	got := out.String()
	if !strings.Contains(got, "D keygrip-specific-pin\n") {
		t.Fatalf("expected keygrip-specific pin from SETKEYINFO, got:\n%s", got)
	}
	if strings.Count(got, "D default-fallback-pin\n") != 2 {
		t.Fatalf("expected 2 fallback pin responses (unknown keygrip + rejected traversal keygrip), got:\n%s", got)
	}
}

func TestAdversarial_RFC72_HeadlessConcurrencyN8FailFastNoDeadlock(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	sshPub, _, pubKeyStr := generateTestKeypair(t)
	if err := SaveSSHKeyRecords([]SSHKeyRecord{{Name: "ci", PublicKey: pubKeyStr}}); err != nil {
		t.Fatalf("SaveSSHKeyRecords: %v", err)
	}

	// Headless N=8 subagents with empty cache and OnlyCached=true MUST fail fast without blocking
	ls := locksmith.NewWithCache(&mockAgentCache{secrets: make(map[string]locksmith.Secret)})
	ls.Backend = &errorMockAgentBackend{err: errors.New("must not invoke interactive backend")}
	ls.Options.OnlyCached = true

	ag := NewLocksmithAgent(ls)
	const workers = 8
	var wg sync.WaitGroup
	errCount := make(chan bool, workers)
	start := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := ag.Sign(sshPub, []byte("challenge")); err != nil {
				errCount <- true
			}
		}()
	}
	wg.Wait()
	close(errCount)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("headless N=8 sign calls stalled: %v", time.Since(start))
	}
	if len(errCount) != workers {
		t.Fatalf("expected all %d headless workers to fail fast on cache miss, got %d", workers, len(errCount))
	}
}

func TestAdversarial_RFC72_GenerateVaultKeyZeroDiskTouch(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	if _, err := GenerateVaultKey(ls, "../escape"); err == nil {
		t.Fatal("FAIL-OPEN: path traversal key name was accepted by GenerateVaultKey")
	}

	rec, err := GenerateVaultKey(ls, "github-ed25519")
	if err != nil {
		t.Fatalf("GenerateVaultKey failed: %v", err)
	}
	if rec.Enclave || !strings.HasPrefix(rec.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected vault key record: %+v", rec)
	}

	// Verify zero plaintext private key files exist in ~/.ssh
	if entries, statErr := os.ReadDir(filepath.Join(tmpDir, ".ssh")); statErr == nil && len(entries) > 0 {
		t.Fatalf("expected zero files in ~/.ssh, found %d", len(entries))
	}

	// Verify signing succeeds via LocksmithAgent and verifies against the public key
	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rec.PublicKey))
	if err != nil {
		t.Fatalf("parse pubkey: %v", err)
	}
	payload := []byte("ssh-ed25519-vault-handshake")
	ag := NewLocksmithAgent(ls)
	sig, err := ag.Sign(pubKey, payload)
	if err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if err := pubKey.Verify(payload, sig); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}
}
