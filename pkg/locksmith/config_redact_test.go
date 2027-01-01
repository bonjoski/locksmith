package locksmith

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
)

func TestConfigLogValueRedactsSensitiveFields(t *testing.T) {
	wantDSN := "postgres" + "://admin:" + "superpw@127.0.0.1:5432/vault"
	wantKey := "sk-" + "test-" + "locksmith-cfg"

	cfg := Config{
		Auth: AuthConfig{RequireBiometrics: true},
		Rotation: []RotationRule{
			{
				Secret:    "db/prod",
				Rotator:   "url-json",
				SourceURL: wantDSN,
				Metadata:  map[string]string{"api_key": wantKey},
			},
		},
		Integrations: map[string]IntegrationConfig{
			"custom": {
				Command: "custom-helper",
				Env:     map[string]string{"API_KEY": wantKey},
			},
		},
		Shell: ShellConfig{
			Env: map[string]string{"DB_DSN": wantDSN},
		},
	}

	for _, format := range []string{"json", "text"} {
		var buf bytes.Buffer
		logger := logging.NewLogger(logging.Config{
			Format: format,
			Level:  slog.LevelDebug,
			Writer: &buf,
		})
		logger.Info("loaded config",
			"config", cfg,
			"rotation", cfg.Rotation[0],
			"integration", cfg.Integrations["custom"],
			"shell", cfg.Shell,
		)
		out := buf.String()
		if strings.Contains(out, wantDSN) || strings.Contains(out, wantKey) {
			t.Fatalf("format=%s leaked sensitive config value: %s", format, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("format=%s missing [REDACTED] marker: %s", format, out)
		}
	}
}

func TestConfigStringGoStringRedaction(t *testing.T) {
	wantDSN := "postgres" + "://admin:" + "superpw@127.0.0.1:5432/vault"
	wantKey := "sk-" + "test-" + "locksmith-str"

	cfg := Config{
		Auth: AuthConfig{RequireBiometrics: true},
		Rotation: []RotationRule{
			{
				Secret:    "db/prod",
				Rotator:   "url-json",
				SourceURL: wantDSN,
				Metadata:  map[string]string{"api_key": wantKey},
			},
		},
		Integrations: map[string]IntegrationConfig{
			"custom": {
				Command: "custom-helper",
				Env:     map[string]string{"API_KEY": wantKey},
			},
		},
		Shell: ShellConfig{
			Env: map[string]string{"DB_DSN": wantDSN},
		},
	}

	for _, target := range []any{cfg, cfg.Rotation[0], cfg.Integrations["custom"], cfg.Shell} {
		for _, formatted := range []string{
			fmt.Sprintf("%s", target),
			fmt.Sprintf("%v", target),
			fmt.Sprintf("%#v", target),
			fmt.Sprintf("%+v", target),
		} {
			if strings.Contains(formatted, wantDSN) || strings.Contains(formatted, wantKey) {
				t.Fatalf("%T formatting leaked sensitive value: %s", target, formatted)
			}
			if !strings.Contains(formatted, "[REDACTED") {
				t.Fatalf("%T formatting missing [REDACTED]: %s", target, formatted)
			}
		}
	}
}
