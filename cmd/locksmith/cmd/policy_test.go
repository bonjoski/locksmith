package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
)

func TestPolicyCmd_SkipsVaultInitZeroBiometrics(t *testing.T) {
	pCmd := newPolicyCmd()
	if !shouldSkipVaultInit(pCmd) {
		t.Fatalf("locksmith policy must skip vault init (zero Touch ID)")
	}
	for _, sub := range pCmd.Commands() {
		if !shouldSkipVaultInit(sub) {
			t.Fatalf("locksmith policy %s must skip vault init (zero Touch ID)", sub.Name())
		}
	}

	// Smoke-test manifest & validate end-to-end without initializing vault.
	var out bytes.Buffer
	pCmd.SetOut(&out)
	pCmd.SetErr(&bytes.Buffer{})
	pCmd.SetArgs([]string{"manifest"})
	if err := pCmd.Execute(); err != nil {
		t.Fatalf("manifest failed: %v", err)
	}
	if !strings.Contains(out.String(), `"tool": "locksmith"`) {
		t.Fatalf("unexpected manifest output: %s", out.String())
	}

	out.Reset()
	pCmd.SetIn(strings.NewReader(`{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}`))
	pCmd.SetArgs([]string{"validate", "--stdin"})
	if err := pCmd.Execute(); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	var resp epvp.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || !resp.Valid {
		t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
	}
}
