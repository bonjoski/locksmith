package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func TestAWSCredsPlugin_JSONSchema(t *testing.T) {
	_, _ = setupTest()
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
	_ = ls.SetWithBiometrics("aws/dev/access_key_id", akBuf, exp, false)
	_ = ls.SetWithBiometrics("aws/dev/secret_access_key", skBuf, exp, false)
	_ = ls.SetWithBiometrics("aws/dev/session_token", []byte("synthetic-session-tok"), exp, false)

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"aws-creds", "dev"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("aws-creds failed: %v", err)
	}

	var parsed AWSCredentialProcessResponse
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal aws-creds JSON: %v (raw=%s)", err, out.String())
	}
	if parsed.Version != 1 || parsed.AccessKeyId != ak || parsed.SecretAccessKey != sk || parsed.SessionToken != "synthetic-session-tok" || parsed.Expiration == "" {
		t.Fatalf("unexpected aws-creds payload: %+v", parsed)
	}
}

func TestDockerCredPlugin_StoreGetListErase(t *testing.T) {
	_, _ = setupTest()

	// Store
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetIn(strings.NewReader(`{"ServerURL":"https://ghcr.io","Username":"octocat","Secret":"synthetic-docker-pat"}`))
	rootCmd.SetArgs([]string{"docker-cred", "store"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("docker-cred store failed: %v", err)
	}

	// Get
	out.Reset()
	rootCmd.SetIn(strings.NewReader("https://ghcr.io"))
	rootCmd.SetArgs([]string{"docker-cred", "get"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("docker-cred get failed: %v", err)
	}
	var got DockerCredential
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal docker-cred get: %v", err)
	}
	if got.ServerURL != "https://ghcr.io" || got.Username != "octocat" || got.Secret != "synthetic-docker-pat" {
		t.Fatalf("unexpected docker-cred get result: %+v", got)
	}

	// List (must contain username only, never secret!)
	out.Reset()
	rootCmd.SetArgs([]string{"docker-cred", "list"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("docker-cred list failed: %v", err)
	}
	if strings.Contains(out.String(), "synthetic-docker-pat") {
		t.Fatal("SECRET LEAK: docker-cred list exposed secret value")
	}
	if !strings.Contains(out.String(), `"https://ghcr.io":"octocat"`) {
		t.Fatalf("expected ghcr.io -> octocat in list output, got %s", out.String())
	}

	// Erase
	out.Reset()
	rootCmd.SetIn(strings.NewReader("https://ghcr.io"))
	rootCmd.SetArgs([]string{"docker-cred", "erase"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("docker-cred erase failed: %v", err)
	}

	// Get after erase must fail
	out.Reset()
	rootCmd.SetIn(strings.NewReader("https://ghcr.io"))
	rootCmd.SetArgs([]string{"docker-cred", "get"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected docker-cred get to fail after erase")
	}
}

func TestKubeTokenPlugin_ExecCredentialSchema(t *testing.T) {
	_, _ = setupTest()
	_ = ls.SetWithBiometrics("kube/prod-us/token", []byte("synthetic-k8s-bearer-token"), time.Now().Add(time.Hour), false)

	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetArgs([]string{"kube-token", "prod-us"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("kube-token failed: %v", err)
	}

	var parsed KubeExecCredential
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal kube-token: %v", err)
	}
	if parsed.APIVersion != "client.authentication.k8s.io/v1" || parsed.Kind != "ExecCredential" || parsed.Status.Token != "synthetic-k8s-bearer-token" {
		t.Fatalf("unexpected kube ExecCredential: %+v", parsed)
	}
}

func TestDoctorWorkstationCLI_JSON(t *testing.T) {
	_, _ = setupTest()
	cleanHome := t.TempDir()
	var out bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs([]string{"doctor", "--workstation", "--json", "--home", cleanHome})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("doctor --workstation failed on clean home: %v", err)
	}

	var report locksmith.WorkstationDoctorReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal doctor JSON: %v (raw=%s)", err, out.String())
	}
	if report.SchemaVersion != locksmith.WorkstationDoctorSchemaVersion || !report.Passed || report.ChecksRun != 5 || report.ChecksPassed != 5 {
		t.Fatalf("unexpected clean doctor report: %+v", report)
	}

	// Dirty home returns structured v1 JSON + non-nil FixForwardError
	_, _ = setupTest()
	dirtyHome := t.TempDir()
	fakeNpm := "npm_" + strings.Repeat("0", 16)
	_ = os.WriteFile(filepath.Join(dirtyHome, ".npmrc"), []byte("//registry.npmjs.org/:_authToken="+fakeNpm+"\n"), 0600)
	out.Reset()
	var errOut bytes.Buffer
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&errOut)
	rootCmd.SetArgs([]string{"doctor", "--workstation", "--json", "--home", dirtyHome})
	if err := rootCmd.Execute(); err == nil {
		t.Fatal("expected doctor --workstation to fail on dirty home")
	}
	var dirtyReport locksmith.WorkstationDoctorReport
	if err := json.Unmarshal(out.Bytes(), &dirtyReport); err != nil {
		t.Fatalf("expected valid JSON even on failing doctor run: %v (raw=%s)", err, out.String())
	}
	if dirtyReport.Passed || len(dirtyReport.Findings) == 0 {
		t.Fatalf("expected dirty report with findings, got %+v", dirtyReport)
	}
}
