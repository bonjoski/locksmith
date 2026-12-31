//go:build locksmith_test_harness

package cmd

import (
	"encoding/json"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

// In test harness builds, defaultInitTestHarness activates MockBackend when LOCKSMITH_MOCK_BACKEND=1.
func TestAdversarial_TestHarnessActivationInHarnessBuild(t *testing.T) {
	t.Setenv("LOCKSMITH_MOCK_BACKEND", "1")
	app := NewApp(locksmith.Version)
	app.Config = &locksmith.Config{
		Auth: locksmith.AuthConfig{RequireBiometrics: true},
	}
	if !defaultInitTestHarness(app) {
		t.Fatalf("Expected defaultInitTestHarness to return true in test harness build with LOCKSMITH_MOCK_BACKEND=1")
	}
	if app.Locksmith == nil {
		t.Fatalf("Expected defaultInitTestHarness to populate app.Locksmith")
	}
}

func TestHarnessWiresSecretNameCheckerUnderEPVP(t *testing.T) {
	pol := epvp.DefaultPolicy()
	pol.DisallowedSecretPrefixes = []string{"FORBIDDEN_"}
	raw, err := json.Marshal(pol)
	if err != nil {
		t.Fatalf("marshal policy: %v", err)
	}
	t.Setenv("LOCKSMITH_MOCK_BACKEND", "1")
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", string(raw))

	app := NewApp(locksmith.Version)
	root := NewRootCmd(app)
	root.SetArgs([]string{"list"})
	if err := root.Execute(); err != nil {
		t.Fatalf("root.Execute(list) failed: %v", err)
	}
	if app.Locksmith == nil {
		t.Fatalf("expected test harness to initialize app.Locksmith")
	}
	if app.Locksmith.Options.SecretNameChecker == nil {
		t.Fatalf("expected SecretNameChecker to be wired under EPVP policy in harness build")
	}
}
