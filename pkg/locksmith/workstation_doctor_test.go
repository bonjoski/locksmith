package locksmith

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestRunWorkstationDoctor_CleanHomePasses(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	// Encrypted SSH key with strict 0600 permissions should pass cleanly
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "clean", []byte("strong-passphrase"))
	if err != nil {
		t.Fatalf("marshal encrypted key: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_ed25519"), pem.EncodeToMemory(encBlock), 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	report, err := RunWorkstationDoctor(home)
	if err != nil {
		t.Fatalf("RunWorkstationDoctor failed: %v", err)
	}
	if !report.Passed || len(report.Findings) != 0 {
		t.Fatalf("expected clean workstation report to pass with 0 findings, got %+v", report)
	}
}

func TestRunWorkstationDoctor_DetectsAllHygieneGapsWithZeroRawSecretLeak(t *testing.T) {
	home := t.TempDir()

	// Construct low-entropy synthetic fixtures via concatenation so secret scanners never trigger
	awsSecret := "test-" + strings.Repeat("a", 24)
	npmTok := "npm_" + strings.Repeat("0", 24)
	ghTok := "ghp_" + strings.Repeat("0", 28)
	dockerB64 := "dGVzdDp0ZXN0"
	pgPass := "test_pg_pass_0000"
	mcpKey := "sk-" + "ant-" + strings.Repeat("0", 24)

	// 1. World-readable + unencrypted SSH key
	sshDir := filepath.Join(home, ".ssh")
	_ = os.MkdirAll(sshDir, 0755)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	plainBlock, _ := ssh.MarshalPrivateKey(priv, "unencrypted")
	keyPath := filepath.Join(sshDir, "id_ed25519")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(plainBlock), 0644)

	// 2. Plaintext dotfiles
	writeHomeFile := func(rel, content string) {
		p := filepath.Join(home, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0700)
		b := []byte(content)
		defer func() {
			for i := range b {
				b[i] = 0
			}
		}()
		_ = os.WriteFile(p, b, 0600)
	}
	writeHomeFile(".aws/credentials", "[default]\naws_access_key_id = AKIA"+strings.Repeat("0", 16)+"\naws_secret_access_key = "+awsSecret+"\n")
	writeHomeFile(".docker/config.json", `{"auths":{"https://index.docker.io/v1/":{"auth":"`+dockerB64+`"}}}`)
	writeHomeFile(".npmrc", "//registry.npmjs.org/:_authToken="+npmTok+"\n")
	writeHomeFile(".pypirc", "[pypi]\nusername = __token__\npassword = pypi-synthetic-secret\n")
	writeHomeFile(".netrc", "machine api.example.com login alice password netrc-synthetic-secret\n")
	writeHomeFile(".git-credentials", "https://alice:git-synthetic-secret@github.com\n")
	writeHomeFile(".cargo/credentials.toml", "[registry]\ntoken = \"cargo-synthetic-secret\"\n")
	writeHomeFile(".terraform.d/credentials.tfrc.json", `{"credentials":{"app.terraform.io":{"token":"tf-synthetic-secret"}}}`)
	writeHomeFile(".pgpass", "localhost:5432:mydb:postgres:"+pgPass+"\n")
	writeHomeFile(".gemini/antigravity/mcp_config.json", `{"mcpServers":{"demo":{"env":{"api_key":"`+mcpKey+`"}}}}`)
	writeHomeFile(".zsh_history", "export GITHUB_TOKEN="+ghTok+"\n")

	report, err := RunWorkstationDoctor(home)
	if err != nil {
		t.Fatalf("RunWorkstationDoctor failed: %v", err)
	}
	if report.Passed {
		t.Fatal("FAIL-OPEN: expected workstation doctor to fail on plaintext credentials and 0644 SSH key")
	}

	rawJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	jsonStr := string(rawJSON)

	// Zero-secret-leak invariant: NONE of the raw secret values may appear in the report!
	for _, secret := range []string{awsSecret, npmTok, ghTok, dockerB64, pgPass, mcpKey, "pypi-synthetic-secret", "netrc-synthetic-secret", "git-synthetic-secret", "cargo-synthetic-secret", "tf-synthetic-secret"} {
		if strings.Contains(jsonStr, secret) {
			t.Fatalf("SECRET LEAK: workstation doctor report leaked raw secret %q", secret)
		}
	}

	wantRules := []string{
		"LOCKSMITH-WS-SSH-UNENCRYPTED",
		"LOCKSMITH-WS-AWS-PLAINTEXT",
		"LOCKSMITH-WS-DOCKER-PLAINTEXT",
		"LOCKSMITH-WS-TERRAFORM-PLAINTEXT",
		"LOCKSMITH-WS-NPMRC-PLAINTEXT",
		"LOCKSMITH-WS-PYPIRC-PLAINTEXT",
		"LOCKSMITH-WS-NETRC-PLAINTEXT",
		"LOCKSMITH-WS-GIT-CREDENTIALS",
		"LOCKSMITH-WS-PKG-CREDENTIALS",
		"LOCKSMITH-WS-PGPASS-PLAINTEXT",
		"LOCKSMITH-WS-MCP-PLAINTEXT",
		"LOCKSMITH-WS-SHELL-SECRET",
	}
	if runtime.GOOS != "windows" {
		wantRules = append(wantRules, "LOCKSMITH-WS-SSH-DIR-PERM", "LOCKSMITH-WS-SSH-KEY-PERM")
	}
	seen := make(map[string]bool)
	for _, f := range report.Findings {
		seen[f.RuleID] = true
		if f.RemediationCmd == "" {
			t.Errorf("finding %s missing RemediationCmd", f.RuleID)
		}
	}
	for _, r := range wantRules {
		if !seen[r] {
			t.Errorf("expected rule %s to fire, findings=%+v", r, report.Findings)
		}
	}
}
