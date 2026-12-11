package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/migrate"
)

func TestMigrateCommand_DefaultRetainsSource(t *testing.T) {
	outBuf, errBuf := setupTest()
	defer func() {
		showWhy = false
		nonInteractive = false
	}()

	ws := t.TempDir()
	canary := "sk-live-CANARY999"
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("OPENAI_API_KEY="+canary+"\nSTRIPE_KEY=sk_test_123\n"), 0600); err != nil {
		t.Fatal(err)
	}

	rootCmd.SetArgs([]string{"migrate", ".env", "--dir", ws, "--project", "demo-app", "--why"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("locksmith migrate failed: %v (stderr: %s)", err, errBuf.String())
	}

	out := outBuf.String()
	if !strings.Contains(out, "imported 2 secrets") || !strings.Contains(out, "project/demo-app") {
		t.Fatalf("unexpected migrate output:\n%s", out)
	}
	if !strings.Contains(out, "Deep Dive (--why):") {
		t.Fatalf("expected --why deep dive in output:\n%s", out)
	}
	if strings.Contains(out, canary) || strings.Contains(errBuf.String(), canary) {
		t.Fatalf("canary secret leaked into CLI output!")
	}
	if _, err := os.Stat(filepath.Join(ws, ".env")); err != nil {
		t.Fatalf("expected default migrate (--shred=false) to retain .env on disk: %v", err)
	}
}

func TestMigrateCommand_ExplicitShredAndKeepPrecedence(t *testing.T) {
	outBuf, errBuf := setupTest()
	ws2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws2, ".env"), []byte("API_TOKEN=tok123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rootCmd.SetArgs([]string{"migrate", ".env", "--dir", ws2, "--project", "json-app", "--shred", "--json"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("locksmith migrate --shred --json failed: %v (stderr: %s)", err, errBuf.String())
	}
	var res migrate.Result
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil {
		t.Fatalf("invalid JSON from migrate --json: %v (raw: %s)", err, outBuf.String())
	}
	if res.ImportedCount != 1 || res.Namespace != "project/json-app" || !res.Shredded {
		t.Fatalf("unexpected JSON result: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(ws2, ".env")); !os.IsNotExist(err) {
		t.Fatalf("expected .env to be shredded when --shred is explicitly passed")
	}

	_, errBuf = setupTest()
	ws3 := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws3, ".env"), []byte("API_TOKEN=tok456\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rootCmd.SetArgs([]string{"migrate", ".env", "--dir", ws3, "--project", "keep-wins", "--shred", "--keep-source", "--json"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("locksmith migrate --shred --keep-source failed: %v (stderr: %s)", err, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(ws3, ".env")); err != nil {
		t.Fatalf("expected --keep-source to override --shred and preserve .env: %v", err)
	}
}

func TestMigrateCommand_NonInteractiveSucceeds(t *testing.T) {
	outBuf, errBuf := setupTest()
	ws4 := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws4, ".env"), []byte("API_TOKEN=tok789\n"), 0600); err != nil {
		t.Fatal(err)
	}
	rootCmd.SetArgs([]string{"--non-interactive", "migrate", ".env", "--dir", ws4, "--project", "headless-ok", "--json"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("locksmith --non-interactive migrate failed: %v (stderr: %s)", err, errBuf.String())
	}
	var res4 migrate.Result
	if err := json.Unmarshal(outBuf.Bytes(), &res4); err != nil {
		t.Fatalf("invalid JSON from --non-interactive migrate: %v", err)
	}
	if res4.ImportedCount != 1 || res4.Shredded {
		t.Fatalf("expected ImportedCount=1, Shredded=false in non-interactive default, got %+v", res4)
	}
}
