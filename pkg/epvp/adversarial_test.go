package epvp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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
	if doc["tool"] != ToolName || doc["manifest_version"] != "1.0" {
		t.Fatalf("unexpected manifest header: %+v", doc)
	}
	if doc["version"] != locksmith.Version {
		t.Fatalf("manifest version %q != locksmith.Version %q", doc["version"], locksmith.Version)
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

func TestValidate_AdversarialVectors(t *testing.T) {
	okReq := `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15,"allowed_key_algorithms":["Ed25519"]}}`
	if resp := ValidateReader(strings.NewReader(okReq)); !resp.Valid {
		t.Fatalf("expected valid baseline request, got %+v", resp)
	}

	badCases := []struct {
		name, payload, wantCode string
	}{
		{"empty", "", "EMPTY_INPUT"},
		{"trailing smuggling", okReq + `{"x":1}`, "TRAILING_DATA"},
		{"wrong protocol", `{"protocol_version":"2.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}`, "UNSUPPORTED_PROTOCOL"},
		{"spoofed tool", `{"protocol_version":"1.0","tool":"airlock","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}`, "TOOL_MISMATCH"},
		{"missing required", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true}}`, "REQUIRED_FIELD"},
		{"unknown field", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15,"bypass_touch_id":true}}`, "UNKNOWN_FIELD"},
		{"invalid algorithm", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15,"allowed_key_algorithms":["MD5"]}}`, "INVALID_ENUM"},
		{"lease ttl out of range", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":999}}`, "OUT_OF_RANGE"},
		{"float int confusion", `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15.5}}`, "INVALID_TYPE"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			resp := ValidateReader(strings.NewReader(tc.payload))
			if resp.Valid {
				t.Fatalf("expected fail-closed for %q", tc.name)
			}
			found := false
			for _, e := range resp.Errors {
				if e.Code == tc.wantCode {
					found = true
				}
			}
			if !found {
				t.Fatalf("expected code %q, got %+v", tc.wantCode, resp.Errors)
			}
		})
	}
}

func TestValidate_PayloadTooLargeAndConcurrency(t *testing.T) {
	oversized := strings.Repeat("a", MaxRequestBytes+64)
	if resp := ValidateReader(strings.NewReader(oversized)); resp.Valid || resp.Errors[0].Code != "PAYLOAD_TOO_LARGE" {
		t.Fatalf("expected PAYLOAD_TOO_LARGE, got %+v", resp)
	}

	okReq := `{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}`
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
