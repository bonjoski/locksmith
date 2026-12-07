package locksmith

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestVersionConstantAndProvenance(t *testing.T) {
	if Version != "3.5.5" {
		t.Fatalf("expected Version 3.5.5, got %q", Version)
	}
	info := GetVersionInfo("")
	if info.Version != Version {
		t.Fatalf("expected VersionInfo.Version=%q, got %q", Version, info.Version)
	}
	if info.GoVersion != runtime.Version() || !strings.HasPrefix(info.GoVersion, "go") {
		t.Fatalf("unexpected GoVersion: %q", info.GoVersion)
	}
	if info.Commit == "" || info.BuildDate == "" {
		t.Fatalf("expected non-empty Commit and BuildDate defaults, got %+v", info)
	}

	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("marshal VersionInfo: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal VersionInfo: %v", err)
	}
	for _, field := range []string{"version", "commit", "build_date", "go_version", "codesigned"} {
		if _, ok := decoded[field]; !ok {
			t.Fatalf("missing expected provenance field %q in %s", field, string(raw))
		}
	}
}
