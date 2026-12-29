package agent

import (
	"bytes"
	"crypto/ed25519"
	cryptoRand "crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"golang.org/x/crypto/ssh"
	sshAgent "golang.org/x/crypto/ssh/agent"
)

func TestPQCSSH_PreferredKeyExchangesAndHostKeyAlgos(t *testing.T) {
	kex, err := PreferredKeyExchanges()
	if err != nil {
		t.Fatalf("PreferredKeyExchanges failed: %v", err)
	}
	if kex[0] != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("expected %s first, got %v", ssh.KeyExchangeMLKEM768X25519, kex)
	}
	if slices.Contains(kex, ssh.InsecureKeyExchangeDH14SHA1) {
		t.Fatalf("insecure KEX %s unexpectedly present in %v", ssh.InsecureKeyExchangeDH14SHA1, kex)
	}

	defaultHosts, err := PreferredHostKeyAlgorithms(false)
	if err != nil {
		t.Fatalf("PreferredHostKeyAlgorithms(false) failed: %v", err)
	}
	if defaultHosts[0] == ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("expected legacy default host key order when preferComposite=false, got %v", defaultHosts)
	}
	if !slices.Contains(defaultHosts, ssh.KeyAlgoMLDSA44Ed25519) {
		t.Fatalf("expected %s in supported host key algorithms, got %v", ssh.KeyAlgoMLDSA44Ed25519, defaultHosts)
	}

	pqcHosts, err := PreferredHostKeyAlgorithms(true)
	if err != nil {
		t.Fatalf("PreferredHostKeyAlgorithms(true) failed: %v", err)
	}
	if pqcHosts[0] != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("expected %s first when preferComposite=true, got %v", ssh.KeyAlgoMLDSA44Ed25519, pqcHosts)
	}
	if !slices.Contains(pqcHosts, ssh.KeyAlgoED25519) {
		t.Fatalf("expected legacy fallback %s retained, got %v", ssh.KeyAlgoED25519, pqcHosts)
	}
}

func TestPQCSSH_GenerateVaultCompositeKeyAndAgentRoundTrip(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	if _, err := GenerateVaultCompositeKey(ls, ".."); err == nil {
		t.Fatal("expected '..' key name to be rejected")
	}

	rec, err := GenerateVaultCompositeKey(ls, "pqc-user")
	if err != nil {
		t.Fatalf("GenerateVaultCompositeKey failed: %v", err)
	}
	if rec.Enclave || !strings.HasPrefix(rec.PublicKey, ssh.KeyAlgoMLDSA44Ed25519+" ") {
		t.Fatalf("unexpected composite record: %+v", rec)
	}
	if entries, statErr := os.ReadDir(filepath.Join(tmpDir, ".ssh")); statErr == nil && len(entries) > 0 {
		t.Fatalf("expected zero disk private keys in ~/.ssh, found %d", len(entries))
	}

	ag := NewLocksmithAgent(ls)
	keys, err := ag.List()
	if err != nil || len(keys) != 1 || keys[0].Format != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("unexpected agent.List result: keys=%v err=%v", keys, err)
	}

	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rec.PublicKey))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey failed: %v", err)
	}
	payload := []byte("composite-ssh-agent-challenge")
	sig, err := ag.Sign(pubKey, payload)
	if err != nil {
		t.Fatalf("agent.Sign failed: %v", err)
	}
	if sig.Format != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("unexpected signature format %q", sig.Format)
	}
	if err := pubKey.Verify(payload, sig); err != nil {
		t.Fatalf("composite signature verification failed: %v", err)
	}
	// Flipping one byte must fail composite verification (fail-closed)
	tampered := &ssh.Signature{Format: sig.Format, Blob: bytes.Clone(sig.Blob)}
	tampered.Blob[0] ^= 0xff
	if err := pubKey.Verify(payload, tampered); err == nil {
		t.Fatal("tampered composite signature unexpectedly verified")
	}
}

func TestPQCSSH_AgentSignRejectsVaultKeySubstitution(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	compRec, err := GenerateVaultCompositeKey(ls, "pinned-pqc")
	if err != nil {
		t.Fatalf("GenerateVaultCompositeKey failed: %v", err)
	}
	compPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(compRec.PublicKey))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey failed: %v", err)
	}

	// Replace vault entry with a classical Ed25519 private key while leaving ssh_keys.json unchanged.
	_, classicalPriv, err := ed25519.GenerateKey(cryptoRand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	blk, err := ssh.MarshalPrivateKey(classicalPriv, "swapped")
	if err != nil {
		t.Fatalf("MarshalPrivateKey failed: %v", err)
	}
	rawSec, _ := json.Marshal(locksmith.Secret{
		Value:     pem.EncodeToMemory(blk),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour),
	})
	mb.secrets["ssh/pinned-pqc"] = rawSec
	delete(mc.secrets, "ssh/pinned-pqc")

	ag := NewLocksmithAgent(ls)
	if _, err := ag.Sign(compPub, []byte("challenge")); err == nil {
		t.Fatal("FAIL-OPEN: agent.Sign accepted mismatched vault private key for composite public key")
	}
}

func listenLocalPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer func() { _ = ln.Close() }()

	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		srvCh <- c
	}()

	cliConn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial loopback: %v", err)
	}
	select {
	case srvConn := <-srvCh:
		_ = cliConn.SetDeadline(time.Now().Add(5 * time.Second))
		_ = srvConn.SetDeadline(time.Now().Add(5 * time.Second))
		return cliConn, srvConn
	case aErr := <-errCh:
		_ = cliConn.Close()
		t.Fatalf("accept loopback: %v", aErr)
	case <-time.After(5 * time.Second):
		_ = cliConn.Close()
		t.Fatal("timed out waiting for loopback accept")
	}
	return nil, nil
}

func runInProcessSSHHandshake(t *testing.T, serverCfg *ssh.ServerConfig, clientCfg *ssh.ClientConfig) (ssh.NegotiatedAlgorithms, ssh.NegotiatedAlgorithms, error) {
	t.Helper()
	clientConn, serverConn := listenLocalPair(t)
	defer func() { _ = clientConn.Close() }()
	defer func() { _ = serverConn.Close() }()

	var (
		srvAlgos ssh.NegotiatedAlgorithms
		srvErr   error
		wg       sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc, chans, reqs, err := ssh.NewServerConn(serverConn, serverCfg)
		if err != nil {
			srvErr = err
			return
		}
		defer func() { _ = sc.Close() }()
		if meta, ok := sc.Conn.(ssh.AlgorithmsConnMetadata); ok {
			srvAlgos = meta.Algorithms()
		}
		go ssh.DiscardRequests(reqs)
		for ch := range chans {
			_ = ch.Reject(ssh.UnknownChannelType, "unused")
		}
	}()

	cc, _, reqs, cliErr := ssh.NewClientConn(clientConn, "pipe:22", clientCfg)
	if cliErr != nil {
		_ = serverConn.Close()
		wg.Wait()
		return ssh.NegotiatedAlgorithms{}, srvAlgos, cliErr
	}
	var cliAlgos ssh.NegotiatedAlgorithms
	if meta, ok := cc.(ssh.AlgorithmsConnMetadata); ok {
		cliAlgos = meta.Algorithms()
	}
	go ssh.DiscardRequests(reqs)
	_ = cc.Close()
	wg.Wait()
	if srvErr != nil {
		return cliAlgos, srvAlgos, srvErr
	}
	return cliAlgos, srvAlgos, nil
}

func makeCompositeSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateCompositeKey failed: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey failed: %v", err)
	}
	return signer
}

func makeEd25519Signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(cryptoRand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey failed: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("NewSignerFromKey failed: %v", err)
	}
	return signer
}

func newLocksmithAgentClient(t *testing.T, ag *LocksmithAgent) sshAgent.ExtendedAgent {
	t.Helper()
	c1, c2 := listenLocalPair(t)
	t.Cleanup(func() { _ = c1.Close(); _ = c2.Close() })
	go func() { _ = sshAgent.ServeAgent(ag, c2) }()
	return sshAgent.NewClient(c1)
}

func TestPQCSSH_EndToEndHandshakeCompositeAndLegacy(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	userRec, err := GenerateVaultCompositeKey(ls, "pqc-client")
	if err != nil {
		t.Fatalf("GenerateVaultCompositeKey failed: %v", err)
	}
	userPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(userRec.PublicKey))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey failed: %v", err)
	}
	userPubBytes := userPub.Marshal()

	hostComposite := makeCompositeSigner(t)
	hostLegacy := makeEd25519Signer(t)

	agClient := newLocksmithAgentClient(t, NewLocksmithAgent(ls))

	// 1. Dual-host-key server + preferCompositeHostKey=true negotiates mlkem768x25519-sha256 + ssh-mldsa44-ed25519.
	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), userPubBytes) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized key")
		},
	}
	serverCfg.AddHostKey(hostLegacy)
	serverCfg.AddHostKey(hostComposite)

	cliCfg, err := NewSSHClientConfig("dev", []ssh.AuthMethod{ssh.PublicKeysCallback(agClient.Signers)}, hostComposite.PublicKey(), true)
	if err != nil {
		t.Fatalf("NewSSHClientConfig(composite) failed: %v", err)
	}
	cliAlgos, _, err := runInProcessSSHHandshake(t, serverCfg, cliCfg)
	if err != nil {
		t.Fatalf("composite handshake failed: %v", err)
	}
	if cliAlgos.KeyExchange != ssh.KeyExchangeMLKEM768X25519 {
		t.Fatalf("expected KEX %s, got %s", ssh.KeyExchangeMLKEM768X25519, cliAlgos.KeyExchange)
	}
	if cliAlgos.HostKey != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("expected host key %s, got %s", ssh.KeyAlgoMLDSA44Ed25519, cliAlgos.HostKey)
	}

	// 2. Legacy ssh-ed25519 host key still succeeds with ssh.FixedHostKey (both false and true).
	legacySrv := &ssh.ServerConfig{NoClientAuth: true}
	legacySrv.AddHostKey(hostLegacy)
	for _, preferComp := range []bool{false, true} {
		legCliCfg, err := NewSSHClientConfig("dev", nil, hostLegacy.PublicKey(), preferComp)
		if err != nil {
			t.Fatalf("NewSSHClientConfig(legacy, prefer=%v) failed: %v", preferComp, err)
		}
		legAlgos, _, err := runInProcessSSHHandshake(t, legacySrv, legCliCfg)
		if err != nil {
			t.Fatalf("legacy handshake (prefer=%v) failed: %v", preferComp, err)
		}
		if legAlgos.KeyExchange != ssh.KeyExchangeMLKEM768X25519 {
			t.Fatalf("expected KEX %s, got %s", ssh.KeyExchangeMLKEM768X25519, legAlgos.KeyExchange)
		}
		if legAlgos.HostKey != ssh.KeyAlgoED25519 {
			t.Fatalf("expected host key %s, got %s", ssh.KeyAlgoED25519, legAlgos.HostKey)
		}
	}

	// 3. Mismatched host key is rejected fail-closed even when preferCompositeHostKey=true.
	if _, _, err := runInProcessSSHHandshake(t, legacySrv, cliCfg); err == nil {
		t.Fatal("FAIL-OPEN: composite-pinned client accepted legacy ed25519 server host key")
	}
}

func TestPQCSSH_MigrateCompositeKeyWithPassphraseAndShred(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	priv, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateCompositeKey failed: %v", err)
	}
	passphrase := []byte("pqc-migration-passphrase")
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "migrated-pqc", passphrase)
	if err != nil {
		t.Fatalf("MarshalPrivateKeyWithPassphrase failed: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("NewPublicKey failed: %v", err)
	}

	sshDir := filepath.Join(tmpDir, ".ssh")
	_ = os.MkdirAll(sshDir, 0700)
	privPath := filepath.Join(sshDir, "id_mldsa44_ed25519")
	pubPath := privPath + ".pub"
	pubLine := string(ssh.MarshalAuthorizedKey(sshPub))
	if err := os.WriteFile(privPath, pem.EncodeToMemory(encBlock), 0600); err != nil {
		t.Fatalf("write priv key: %v", err)
	}
	if err := os.WriteFile(pubPath, []byte(pubLine), 0644); err != nil {
		t.Fatalf("write pub key: %v", err)
	}

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	rec, err := MigrateKey(ls, privPath, "pqc-migrated", passphrase, true)
	if err != nil {
		t.Fatalf("MigrateKey(composite) failed: %v", err)
	}
	if !strings.HasPrefix(rec.PublicKey, ssh.KeyAlgoMLDSA44Ed25519+" ") {
		t.Fatalf("unexpected migrated record: %+v", rec)
	}
	if _, err := os.Stat(privPath); !os.IsNotExist(err) {
		t.Fatalf("expected plaintext composite private key to be shredded")
	}
	if gotPub, err := os.ReadFile(pubPath); err != nil || string(gotPub) != pubLine {
		t.Fatalf("expected .pub file preserved intact, got err=%v", err)
	}
}

func TestPQCSSH_ClientConfigRejectsNilHostKey(t *testing.T) {
	if _, err := NewSSHClientConfig("dev", nil, nil, true); err == nil {
		t.Fatal("expected nil hostKey to fail closed")
	}
	signer := makeEd25519Signer(t)
	cfg, err := NewSSHClientConfig("dev", nil, signer.PublicKey(), false)
	if err != nil {
		t.Fatalf("NewSSHClientConfig failed: %v", err)
	}
	if cfg.Timeout <= 0 {
		t.Fatalf("expected positive default SSH client timeout, got %v", cfg.Timeout)
	}
}

func TestPQCSSH_SymlinkedRegistryAndConcurrentUpsert(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	mb := &mockAgentBackend{secrets: make(map[string][]byte)}
	mc := &mockAgentCache{secrets: make(map[string]locksmith.Secret)}
	ls := locksmith.NewWithCache(mc)
	ls.Backend = mb

	// 1. Symlinked ssh_keys.json fails closed BEFORE storing orphan key in vault.
	lockDir := filepath.Join(tmpDir, ".locksmith")
	if err := os.MkdirAll(lockDir, 0700); err != nil {
		t.Fatalf("mkdir .locksmith: %v", err)
	}
	victim := filepath.Join(tmpDir, "victim.json")
	if err := os.WriteFile(victim, []byte("[]"), 0600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	symPath := filepath.Join(lockDir, "ssh_keys.json")
	if symErr := os.Symlink(victim, symPath); symErr != nil {
		t.Logf("skipping symlinked ssh_keys.json check on %s (symlink unavailable): %v", runtime.GOOS, symErr)
	} else {
		if _, err := GenerateVaultCompositeKey(ls, "orphan-check"); err == nil {
			t.Fatal("expected symlinked ssh_keys.json to fail closed")
		}
		if _, exists := mb.secrets["ssh/orphan-check"]; exists {
			t.Fatal("vault key was persisted despite symlinked ssh_keys.json failure")
		}
		// 2. Clean up symlink before concurrent upsert check.
		if err := os.Remove(symPath); err != nil {
			t.Fatalf("remove symlink: %v", err)
		}
	}

	// 2. Concurrent N=8 upserts preserve all 8 records with atomic rename.
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			name := "k" + string(rune('0'+idx))
			errs <- upsertSSHKeyRecord(SSHKeyRecord{Name: name, PublicKey: "ssh-ed25519 placeholder"})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent upsertSSHKeyRecord failed: %v", err)
		}
	}
	recs, err := LoadSSHKeyRecords()
	if err != nil || len(recs) != workers {
		t.Fatalf("expected %d records after concurrent upserts, got %d (err=%v)", workers, len(recs), err)
	}
}
