package epvp

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
)

func TestManifest_ParityVersionAndHermeticity(t *testing.T) {
	rootBytes, err := os.ReadFile(filepath.Join("..", "..", "policy.manifest.json"))
	if err != nil {
		t.Fatalf("read repo-root policy.manifest.json: %v", err)
	}
	embedded := ManifestBytes()
	if !bytes.Equal(bytes.TrimSpace(rootBytes), bytes.TrimSpace(embedded)) {
		t.Fatalf("embedded manifest drifted from repo-root policy.manifest.json")
	}

	var doc map[string]any
	if err := json.Unmarshal(embedded, &doc); err != nil {
		t.Fatalf("invalid manifest JSON: %v", err)
	}
	if doc["tool"] != ToolName || doc["version"] != strings.TrimPrefix(locksmith.Version, "v") {
		t.Fatalf("manifest header mismatch: tool=%v version=%v want=%s", doc["tool"], doc["version"], locksmith.Version)
	}

	defaults := doc["defaults"].(map[string]any)
	b, _ := json.Marshal(defaults["baseline"])
	if errs := ValidatePolicyBlock(b); len(errs) > 0 {
		t.Fatalf("baseline default failed validation: %+v", errs)
	}
	if strings.Contains(string(embedded), "file://") || strings.Contains(string(embedded), "/Users/") {
		t.Fatalf("public manifest must not embed local workstation paths")
	}
}

func TestValidate_AdversarialVectorsAndConcurrency(t *testing.T) {
	okReq := `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["ROOT_"]}}`
	if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
		t.Fatalf("expected valid baseline request, got %+v", resp)
	}

	for _, bad := range []struct{ name, payload, code string }{
		{"empty", "", "EMPTY_INPUT"},
		{"trailing", okReq + `{"a":1}`, "TRAILING_DATA"},
		{"wrong proto", `{"protocol_version":"2.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}`, "UNSUPPORTED_PROTOCOL"},
		{"spoofed tool", `{"protocol_version":"1.0","tool":"airlock","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}`, "TOOL_MISMATCH"},
		{"missing required", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true}}`, "REQUIRED_FIELD"},
		{"unknown field", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15,"allow_plaintext":true}}`, "UNKNOWN_FIELD"},
		{"lease out of range", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":999}}`, "OUT_OF_RANGE"},
	} {
		t.Run(bad.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(bad.payload))
			if resp.Valid || len(resp.Errors) == 0 || resp.Errors[0].Code != bad.code {
				t.Fatalf("want %s, got %+v", bad.code, resp)
			}
		})
	}

	if resp := ValidateReader(strings.NewReader(strings.Repeat("a", MaxRequestBytes+64))); resp.Valid || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
					t.Errorf("concurrent validation failed: %+v", resp)
				}
			}
		}()
	}
	wg.Wait()
}

func TestLoadFromEnvValue_FailClosedAndRedacted(t *testing.T) {
	t.Run("unset and valid partial policy", testEnvUnsetAndValidPartial)
	t.Run("rejects invalid and redacted sentinel", testEnvRejectsInvalidRedacted)
}

func testEnvUnsetAndValidPartial(t *testing.T) {
	pol, active, err := LoadFromEnvValue("", false)
	if err != nil || active || !pol.BiometricRequired || pol.MaxLeaseDurationMinutes != 15 || !pol.MCPEnabled {
		t.Fatalf("unexpected unset result: pol=%+v active=%v err=%v", pol, active, err)
	}
	pol, active, err = LoadFromEnvValue(`{"biometric_required":true,"max_lease_duration_minutes":5,"disallowed_secret_prefixes":["TOP_SECRET_"]}`, true)
	if err != nil || !active || pol.MaxLeaseDurationMinutes != 5 || len(pol.DisallowedSecretPrefixes) != 1 {
		t.Fatalf("unexpected valid partial policy: pol=%+v active=%v err=%v", pol, active, err)
	}
}

func testEnvRejectsInvalidRedacted(t *testing.T) {
	const sentinel = "RAW_LOCKSMITH_SECRET_VALUE_9911"
	badCases := []struct {
		name string
		raw  string
	}{
		{"empty", "   "},
		{"oversized", `{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["` + strings.Repeat("Z", MaxEnvPolicyBytes+16) + `"]}`},
		{"unknown field", `{"biometric_required":true,"max_lease_duration_minutes":15,"evil":"` + sentinel + `"}`},
		{"unknown key sentinel", `{"biometric_required":true,"max_lease_duration_minutes":15,"` + sentinel + `":true}`},
		{"duplicate key", `{"biometric_required":false,"biometric_required":true,"max_lease_duration_minutes":15}`},
		{"trailing token", `{"biometric_required":true,"max_lease_duration_minutes":15}{"extra":1}`},
		{"missing required", `{"biometric_required":true}`},
		{"whitespace array item", `{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["   "]}`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, isSet, err := LoadFromEnvValue(tc.raw, true)
			if !isSet || err == nil {
				t.Fatalf("expected fail-closed error for %s", tc.name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("expected ErrPolicyInvalid unwrap, got %v", err)
			}
			var pe *PolicyError
			if tc.name == "unknown key sentinel" && errors.As(err, &pe) && pe.Field != "$" {
				t.Fatalf("UNKNOWN_FIELD must report Field='$', got %q", pe.Field)
			}
			if strings.Contains(err.Error(), sentinel) || strings.Contains(err.Error(), strings.Repeat("Z", 16)) {
				t.Fatalf("RAW_LEAK: error echoed raw policy payload: %q", err.Error())
			}
		})
	}
}

func TestPolicy_DomainChecks(t *testing.T) {
	t.Run("secret names and mcp tools", testPolicySecretAndMCPChecks)
	t.Run("cert ttl and lease clamp", testPolicyCertTTLAndLeaseClamp)
	t.Run("empty allowlists and spiffe wildcards", testPolicyAllowlistsAndSPIFFE)
	t.Run("depth cap and control chars", testPolicyDepthAndControlChars)
}

func testPolicySecretAndMCPChecks(t *testing.T) {
	pol := DefaultPolicy()
	if err := pol.CheckSecretNameAllowed("OPENAI_API_KEY"); err != nil {
		t.Fatalf("expected safe key allowed: %v", err)
	}
	if err := pol.CheckSecretNameAllowed("root_admin_key"); err == nil {
		t.Fatalf("expected disallowed prefix blocked case-insensitively")
	}
	if err := pol.CheckMCPToolAllowed("locksmith_list_secrets"); err != nil {
		t.Fatalf("expected prefixed list_secrets allowed: %v", err)
	}
	if err := pol.CheckMCPToolAllowed("locksmith_checkout_lease"); err == nil {
		t.Fatalf("expected unlisted checkout_lease blocked under strict allowlist")
	}
}

func testPolicyCertTTLAndLeaseClamp(t *testing.T) {
	pol := DefaultPolicy()
	if err := pol.CheckCertTTL(24 * time.Hour); err != nil {
		t.Fatalf("expected 24h cert TTL allowed: %v", err)
	}
	if err := pol.CheckCertTTL(25 * time.Hour); err == nil {
		t.Fatalf("expected 25h cert TTL blocked")
	}
	if got := pol.MaxLeaseSeconds(300); got != 300 {
		t.Fatalf("expected 15m clamped to 300s hard cap, got %d", got)
	}
	pol.MaxLeaseDurationMinutes = 2
	if got := pol.MaxLeaseSeconds(300); got != 120 {
		t.Fatalf("expected 2m = 120s, got %d", got)
	}
}

func testPolicyAllowlistsAndSPIFFE(t *testing.T) {
	pol := DefaultPolicy()
	if err := pol.CheckSPIFFEIDAllowed("spiffe://bonjo.dev/agent/worker-1"); err != nil {
		t.Fatalf("expected allowed SPIFFE ID: %v", err)
	}
	if err := pol.CheckSPIFFEIDAllowed("spiffe://evil.example/agent/worker-1"); err == nil {
		t.Fatalf("expected disallowed SPIFFE ID blocked")
	}
	emptyPol := Policy{BiometricRequired: true, MaxLeaseDurationMinutes: 15, MCPEnabled: true, AllowedMCPTools: []string{}, AllowedSPIFFEIDPatterns: []string{}}
	if err := emptyPol.CheckMCPToolAllowed("locksmith_list_secrets"); err == nil || !errors.Is(err, ErrPolicyBlocked) {
		t.Fatalf("empty allowed_mcp_tools must deny all with ErrPolicyBlocked, got %v", err)
	}
	if err := emptyPol.CheckSPIFFEIDAllowed("spiffe://bonjo.dev/agent/a"); err == nil || !errors.Is(err, ErrPolicyBlocked) {
		t.Fatalf("empty allowed_spiffe_id_patterns must deny all with ErrPolicyBlocked, got %v", err)
	}
	spiffePol := Policy{AllowedSPIFFEIDPatterns: []string{"spiffe://bonjo.dev/agent/*", "spiffe://bonjo.dev*"}}
	for _, bad := range []string{
		"spiffe://bonjo.dev.evil.example/agent/a",
		"spiffe://bonjo.dev/agent-admin/a",
		"spiffe://bonjo.dev/agent/../root",
		"spiffe://bonjo.dev/agent/a?x=1",
		"spiffe://bonjo.dev/agent/",
	} {
		if err := spiffePol.CheckSPIFFEIDAllowed(bad); err == nil {
			t.Fatalf("expected SPIFFE ID %q rejected", bad)
		}
	}
}

func testPolicyDepthAndControlChars(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 20) + `1` + strings.Repeat(`}`, 20)
	if _, _, err := LoadFromEnvValue(deep, true); err == nil {
		t.Fatalf("expected deeply nested JSON rejected")
	}
	if _, _, err := LoadFromEnvValue(`{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["bad\u009b[31m"]}`, true); err == nil {
		t.Fatalf("C1 control characters must fail closed")
	}
	if _, _, err := LoadFromEnvValue(`{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["bad\u202eoverride"]}`, true); err == nil {
		t.Fatalf("bidi override runes must fail closed")
	}
	if _, _, err := LoadFromEnvValue(`{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["bad\u200bcf"]}`, true); err == nil {
		t.Fatalf("Unicode Cf zero-width runes must fail closed")
	}
}

func FuzzLoadFromEnvValue(f *testing.F) {
	f.Add(`{"biometric_required":true,"max_lease_duration_minutes":15}`, true)
	f.Add(`{"biometric_required":true,"max_lease_duration_minutes":15,"evil":"SECRET"}`, true)
	f.Add(`{"biometric_required":false,"biometric_required":true,"max_lease_duration_minutes":15}`, true)
	f.Add(`{"biometric_required":true,"max_lease_duration_minutes":15}{"extra":1}`, true)
	f.Fuzz(func(t *testing.T, raw string, isSet bool) {
		_, active, err := LoadFromEnvValue(raw, isSet)
		if !isSet && (active || err != nil) {
			t.Fatalf("unset policy must return active=false err=nil")
		}
	})
}
