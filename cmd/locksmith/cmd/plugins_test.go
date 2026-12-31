package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func TestAWSCredsPlugin_JSONSchema(t *testing.T) {
	env := newTestEnv()
	ak := "AKIA" + strings.Repeat("0", 16)
	sk := "test-" + strings.Repeat("a", 24)
	exp := time.Now().Add(time.Hour)
	akBuf := []byte(ak)
	skBuf := []byte(sk)
	defer func() {
		for i := range akBuf {
			akBuf[i] = 0
		}
		for i := range skBuf {
			skBuf[i] = 0
		}
	}()
	_ = env.app.Locksmith.SetWithBiometrics("aws/dev/access_key_id", akBuf, exp, false)
	_ = env.app.Locksmith.SetWithBiometrics("aws/dev/secret_access_key", skBuf, exp, false)
	_ = env.app.Locksmith.SetWithBiometrics("aws/dev/session_token", []byte("synthetic-session-tok"), exp, false)

	if err := env.exec("aws-creds", "dev"); err != nil {
		t.Fatalf("aws-creds failed: %v", err)
	}

	var parsed AWSCredentialProcessResponse
	if err := json.Unmarshal(env.out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal aws-creds JSON: %v (raw=%s)", err, env.out.String())
	}
	if parsed.Version != 1 || parsed.AccessKeyId != ak || parsed.SecretAccessKey != sk || parsed.SessionToken != "synthetic-session-tok" || parsed.Expiration == "" {
		t.Fatalf("unexpected aws-creds payload: %+v", parsed)
	}
}

func TestDockerCredPlugin_StoreGetListErase(t *testing.T) {
	env := newTestEnv()

	// Store
	env.setIn(`{"ServerURL":"https://ghcr.io","Username":"octocat","Secret":"synthetic-docker-pat"}`)
	if err := env.exec("docker-cred", "store"); err != nil {
		t.Fatalf("docker-cred store failed: %v", err)
	}

	// Get
	env.resetCmd()
	env.setIn("https://ghcr.io")
	if err := env.exec("docker-cred", "get"); err != nil {
		t.Fatalf("docker-cred get failed: %v", err)
	}
	var got DockerCredential
	if err := json.Unmarshal(env.out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal docker-cred get: %v", err)
	}
	if got.ServerURL != "https://ghcr.io" || got.Username != "octocat" || got.Secret != "synthetic-docker-pat" {
		t.Fatalf("unexpected docker-cred get result: %+v", got)
	}

	// List (must contain username only, never secret!)
	env.resetCmd()
	if err := env.exec("docker-cred", "list"); err != nil {
		t.Fatalf("docker-cred list failed: %v", err)
	}
	if strings.Contains(env.out.String(), "synthetic-docker-pat") {
		t.Fatal("SECRET LEAK: docker-cred list exposed secret value")
	}
	if !strings.Contains(env.out.String(), `"https://ghcr.io":"octocat"`) {
		t.Fatalf("expected ghcr.io -> octocat in list output, got %s", env.out.String())
	}

	// Erase
	env.resetCmd()
	env.setIn("https://ghcr.io")
	if err := env.exec("docker-cred", "erase"); err != nil {
		t.Fatalf("docker-cred erase failed: %v", err)
	}

	// Get after erase must fail
	env.resetCmd()
	env.setIn("https://ghcr.io")
	if err := env.exec("docker-cred", "get"); err == nil {
		t.Fatal("expected docker-cred get to fail after erase")
	}
}

func TestKubeTokenPlugin_ExecCredentialSchema(t *testing.T) {
	env := newTestEnv()
	_ = env.app.Locksmith.SetWithBiometrics("kube/prod-us/token", []byte("synthetic-k8s-bearer-token"), time.Now().Add(time.Hour), false)

	if err := env.exec("kube-token", "prod-us"); err != nil {
		t.Fatalf("kube-token failed: %v", err)
	}

	var parsed KubeExecCredential
	if err := json.Unmarshal(env.out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal kube-token: %v", err)
	}
	if parsed.APIVersion != "client.authentication.k8s.io/v1" || parsed.Kind != "ExecCredential" || parsed.Status.Token != "synthetic-k8s-bearer-token" {
		t.Fatalf("unexpected kube ExecCredential: %+v", parsed)
	}
}

func TestDoctorWorkstationCLI_JSON(t *testing.T) {
	env := newTestEnv()
	cleanHome := t.TempDir()
	if err := env.exec("doctor", "--workstation", "--json", "--home", cleanHome); err != nil {
		t.Fatalf("doctor --workstation failed on clean home: %v", err)
	}

	var report locksmith.WorkstationDoctorReport
	if err := json.Unmarshal(env.out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v (raw=%s)", err, env.out.String())
	}
	if report.SchemaVersion != locksmith.WorkstationDoctorSchemaVersion || !report.Passed || report.ChecksRun != 5 || report.ChecksPassed != 5 {
		t.Fatalf("unexpected clean doctor report: %+v", report)
	}

	// Dirty home returns structured v1 JSON + non-nil FixForwardError
	env = newTestEnv()
	dirtyHome := t.TempDir()
	fakeNpm := "npm_" + strings.Repeat("0", 16)
	_ = os.WriteFile(filepath.Join(dirtyHome, ".npmrc"), []byte("//registry.npmjs.org/:_authToken="+fakeNpm+"\n"), 0600)
	if err := env.exec("doctor", "--workstation", "--json", "--home", dirtyHome); err == nil {
		t.Fatal("expected doctor --workstation to fail on dirty home")
	}
	var dirtyReport locksmith.WorkstationDoctorReport
	if err := json.Unmarshal(env.out.Bytes(), &dirtyReport); err != nil {
		t.Fatalf("expected valid JSON even on failing doctor run: %v (raw=%s)", err, env.out.String())
	}
	if dirtyReport.Passed || len(dirtyReport.Findings) == 0 {
		t.Fatalf("expected dirty report with findings, got %+v", dirtyReport)
	}
}
