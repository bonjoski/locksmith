package spiffe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
)

func TestSPIFFEServerConfigAndDeriverRedaction(t *testing.T) {
	wantKey := []byte("0123456789abcdef0123456789abcdef")
	wantToken := "spiffe-" + "bridge-" + "dummy-token-99"

	deriver, err := NewBridgeTokenDeriver(wantKey)
	if err != nil {
		t.Fatalf("NewBridgeTokenDeriver: %v", err)
	}
	if tok := deriver.DeriveToken(42); !deriver.VerifyToken(42, tok) {
		t.Fatal("VerifyToken failed for derived token")
	}

	if got := fmt.Sprintf("%s", any(deriver.masterKey)); got != "[REDACTED]" {
		t.Fatalf("masterKey %%s = %q, want [REDACTED]", got)
	}
	rawJSON, err := json.Marshal(deriver.masterKey)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if string(rawJSON) != `"[REDACTED]"` {
		t.Fatalf("json.Marshal = %s, want \"[REDACTED]\"", string(rawJSON))
	}

	cfg := ServerConfig{
		SocketPath:  "/tmp/test-workload.sock",
		BridgeToken: wantToken,
		BridgeKey:   wantKey,
		TrustDomain: "bonjoski.local",
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelDebug,
			Writer: &buf,
		})
		logger.Info("spiffe config", "cfg", cfg, "master_key", deriver.masterKey)
		out := buf.String()
		if strings.Contains(out, wantToken) || strings.Contains(out, string(wantKey)) {
			t.Fatalf("format=%s leaked bridge secret in log output: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format=%s missing [REDACTED] in log output: %s", format, out)
		}
	}
}

func TestSPIFFEServerConfigStringRedaction(t *testing.T) {
	wantKey := []byte("0123456789abcdef0123456789abcdef")
	wantToken := "spiffe-" + "str-" + "secret-token-77"
	cfg := ServerConfig{
		SocketPath:  "/tmp/test-workload.sock",
		BridgeToken: wantToken,
		BridgeKey:   wantKey,
		TrustDomain: "bonjoski.local",
	}
	for _, formatted := range []string{
		fmt.Sprintf("%s", any(cfg)),
		fmt.Sprintf("%v", cfg),
		fmt.Sprintf("%#v", cfg),
		fmt.Sprintf("%+v", cfg),
	} {
		if strings.Contains(formatted, wantToken) || strings.Contains(formatted, string(wantKey)) {
			t.Fatalf("ServerConfig formatting leaked secret: %s", formatted)
		}
		if !strings.Contains(formatted, "[REDACTED]") {
			t.Fatalf("ServerConfig formatting missing [REDACTED]: %s", formatted)
		}
	}
}
