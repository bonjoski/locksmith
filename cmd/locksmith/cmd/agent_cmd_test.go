package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/agent"
	"golang.org/x/crypto/ssh"
)

func TestAgentAddCommand(t *testing.T) {
	_, _ = setupTest()

	// Set up temporary home for config/keys
	tmpDir, err := os.MkdirTemp("", "locksmith-cli-agent-test-*")
	if err != nil {
		t.Fatalf("Failed to create tmp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	origHome := os.Getenv("HOME")
	origUserProfile := os.Getenv("USERPROFILE")
	os.Setenv("HOME", tmpDir)
	os.Setenv("USERPROFILE", tmpDir)
	defer func() {
		os.Setenv("HOME", origHome)
		os.Setenv("USERPROFILE", origUserProfile)
	}()

	// 1. Generate an SSH keypair and write private key to file
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate ed25519 key: %v", err)
	}

	sshPrivKey, err := ssh.MarshalPrivateKey(privKey, "")
	if err != nil {
		t.Fatalf("Failed to marshal private key: %v", err)
	}

	privPath := filepath.Join(tmpDir, "id_ed25519")
	err = os.WriteFile(privPath, pem.EncodeToMemory(sshPrivKey), 0600)
	if err != nil {
		t.Fatalf("Failed to write private key file: %v", err)
	}

	// 2. Mock backend Set since setupTest injects mockBackend which does nothing
	mb := &mockAgentCLIBackend{secrets: make(map[string][]byte)}
	ls.Backend = mb

	// 3. Execute 'locksmith agent add my-key <path>'
	rootCmd.SetArgs([]string{"agent", "add", "my-key", privPath})
	err = rootCmd.Execute()
	if err != nil {
		t.Fatalf("Execute 'agent add' failed: %v", err)
	}

	// 4. Verification
	// Private key stored in vault
	if _, exists := mb.secrets["ssh/my-key"]; !exists {
		t.Error("Private key was not saved in locksmith vault under 'ssh/my-key'")
	}

	// Public key saved in ssh_keys.json
	records, err := agent.LoadSSHKeyRecords()
	if err != nil {
		t.Fatalf("Failed to load SSH key records: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("Expected 1 SSH key record, got %d", len(records))
	}
	if records[0].Name != "my-key" {
		t.Errorf("Expected key name 'my-key', got '%s'", records[0].Name)
	}

	sshPubKey, _ := ssh.NewPublicKey(pubKey)
	expectedPubStr := string(ssh.MarshalAuthorizedKey(sshPubKey))
	if records[0].PublicKey != expectedPubStr {
		t.Errorf("Expected public key '%s', got '%s'", expectedPubStr, records[0].PublicKey)
	}
}

func writeTempCompositeKey(t *testing.T, dir, comment string) string {
	t.Helper()
	compPriv, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatalf("GenerateCompositeKey failed: %v", err)
	}
	compBlock, err := ssh.MarshalPrivateKey(compPriv, comment)
	if err != nil {
		t.Fatalf("MarshalPrivateKey failed: %v", err)
	}
	privPath := filepath.Join(dir, "id_mldsa44_ed25519")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(compBlock), 0600); err != nil {
		t.Fatalf("write composite key: %v", err)
	}
	return privPath
}

func TestAgentKeygenCompositeAndAddCommands(t *testing.T) {
	_, _ = setupTest()
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	mb := &mockAgentCLIBackend{secrets: make(map[string][]byte)}
	ls.Backend = mb

	// 1. Conflicting --type=mldsa44-ed25519 --enclave=true fails closed.
	rootCmd.SetArgs([]string{"agent", "keygen", "conflict-key", "--type", "mldsa44-ed25519", "--enclave=true"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected conflicting --type and --enclave flags to fail")
	}

	// 2. Unsupported --type and explicit blank --type fail closed.
	rootCmd.SetArgs([]string{"agent", "keygen", "bad-key", "--type", "rsa1024"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected unsupported --type to fail")
	}
	rootCmd.SetArgs([]string{"agent", "keygen", "blank-key", "--type", "   "})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected explicit blank --type to fail")
	}

	// 3. Opt-in composite keygen stores ssh-mldsa44-ed25519 in vault and ssh_keys.json.
	rootCmd.SetArgs([]string{"agent", "keygen", "pqc-key", "--type", "mldsa44-ed25519"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("agent keygen --type mldsa44-ed25519 failed: %v", err)
	}
	if _, exists := mb.secrets["ssh/pqc-key"]; !exists {
		t.Fatal("expected composite private key in vault at ssh/pqc-key")
	}
	records, err := agent.LoadSSHKeyRecords()
	if err != nil || len(records) != 1 || records[0].Enclave {
		t.Fatalf("unexpected SSH key records: %+v err=%v", records, err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(records[0].PublicKey))
	if err != nil || pub.Type() != ssh.KeyAlgoMLDSA44Ed25519 {
		t.Fatalf("expected %s public key, got pub=%v err=%v", ssh.KeyAlgoMLDSA44Ed25519, pub, err)
	}

	// 4. 'locksmith agent add' accepts an external OpenSSH composite key.
	privPath := writeTempCompositeKey(t, tmpDir, "ext-pqc")
	rootCmd.SetArgs([]string{"agent", "add", "ext-pqc", privPath})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("agent add composite key failed: %v", err)
	}
	if _, exists := mb.secrets["ssh/ext-pqc"]; !exists {
		t.Fatal("expected external composite key saved at ssh/ext-pqc")
	}
}

func TestAgentAddRejectsTraversalAndClearsEnclaveMetadata(t *testing.T) {
	_, _ = setupTest()
	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("USERPROFILE", tmpDir)

	mb := &mockAgentCLIBackend{secrets: make(map[string][]byte)}
	ls.Backend = mb

	privPath := writeTempCompositeKey(t, tmpDir, "ext-pqc")

	rootCmd.SetArgs([]string{"agent", "add", "../escape", privPath})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected traversal key name in agent add to fail")
	}
	staleRecords := []agent.SSHKeyRecord{{Name: "ext-pqc", PublicKey: "stale", Enclave: true, KeyTag: "sh.locksmith.v2.ssh.enclave.ext-pqc"}}
	if err := agent.SaveSSHKeyRecords(staleRecords); err != nil {
		t.Fatalf("seed stale enclave record: %v", err)
	}
	rootCmd.SetArgs([]string{"agent", "add", "ext-pqc", privPath})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("agent add overwrite failed: %v", err)
	}
	updated, err := agent.LoadSSHKeyRecords()
	if err != nil || len(updated) != 1 || updated[0].Enclave || updated[0].KeyTag != "" {
		t.Fatalf("expected Enclave/KeyTag cleared on overwrite, got %+v err=%v", updated, err)
	}
}

type mockAgentCLIBackend struct {
	secrets map[string][]byte
}

func (m *mockAgentCLIBackend) Set(service, account string, data []byte, requireBiometrics bool) error {
	m.secrets[account] = data
	return nil
}

func (m *mockAgentCLIBackend) Get(service, account string, useBiometrics bool, prompt string) ([]byte, error) {
	return m.secrets[account], nil
}

func (m *mockAgentCLIBackend) Delete(service, account string, useBiometrics bool, prompt string) error {
	delete(m.secrets, account)
	return nil
}

func (m *mockAgentCLIBackend) List(service string, useBiometrics bool, prompt string) ([]string, error) {
	return nil, nil
}
