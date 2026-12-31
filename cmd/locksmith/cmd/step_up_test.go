package cmd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/stepup"
)

func TestStepUpCommand_Basic(t *testing.T) {
	env := newTestEnv()

	// Mock the biometric authenticator to succeed
	seenPrompt := ""
	env.app.StepUpAuthenticator = func(prompt string) error {
		seenPrompt = prompt
		return nil
	}

	if err := env.exec("step-up", "--challenge=Approve raw disk write", "--severity=CRITICAL"); err != nil {
		t.Fatalf("step-up command failed: %v (stderr: %s)", err, env.err.String())
	}

	if seenPrompt != "[Locksmith CRITICAL] Approve raw disk write" {
		t.Errorf("expected prompt '[Locksmith CRITICAL] Approve raw disk write', got: %q", seenPrompt)
	}

	outStr := env.out.String()
	var token stepup.AttestationToken
	if err := json.Unmarshal([]byte(outStr), &token); err != nil {
		t.Fatalf("failed to parse attestation token JSON output: %v (output: %s)", err, outStr)
	}

	if token.Claims.Challenge != "Approve raw disk write" {
		t.Errorf("expected challenge 'Approve raw disk write', got %q", token.Claims.Challenge)
	}
	if token.Claims.Severity != stepup.SeverityCritical {
		t.Errorf("expected severity CRITICAL, got %q", token.Claims.Severity)
	}
	if token.RawToken == "" {
		t.Errorf("expected non-empty RawToken")
	}

	// Now test verification via CLI
	env.resetCmd()
	if err := env.exec("step-up", "--verify="+token.RawToken, "--raw"); err != nil {
		t.Fatalf("verification command failed: %v", err)
	}
	if !strings.Contains(env.out.String(), "VALID") {
		t.Errorf("expected 'VALID', got: %s", env.out.String())
	}
}

func TestStepUpCommand_RawOutput(t *testing.T) {
	env := newTestEnv()
	env.app.StepUpAuthenticator = func(prompt string) error { return nil }

	if err := env.exec("step-up", "--challenge=Format NVMe", "--severity=HIGH", "--raw"); err != nil {
		t.Fatalf("execute failed: %v", err)
	}

	rawToken := strings.TrimSpace(env.out.String())
	parts := strings.Split(rawToken, ".")
	if len(parts) != 2 {
		t.Fatalf("expected raw token in format <payload>.<sig>, got: %s", rawToken)
	}
}

func TestStepUpCommand_Refusal(t *testing.T) {
	env := newTestEnv()
	env.app.StepUpAuthenticator = func(prompt string) error {
		return errors.New("User canceled authentication")
	}

	err := env.exec("step-up", "--challenge=Delete Database", "--severity=CRITICAL")
	if err == nil {
		t.Fatalf("expected error on user cancellation, got nil")
	}
	if !strings.Contains(err.Error(), "canceled") && !strings.Contains(env.err.String(), "canceled") {
		t.Errorf("expected cancellation in error message, got: %v", err)
	}
}
