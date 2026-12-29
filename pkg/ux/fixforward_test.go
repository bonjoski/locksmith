package ux

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestFixForwardError_RenderAndRenderedDedup(t *testing.T) {
	e := &FixForwardError{
		Code:           "LOCKSMITH_TEST",
		Summary:        "Vault locked\x1b[31m",
		RemediationCmd: "locksmith step-up",
		WhyOneLiner:    "Biometric lease expired.",
		DeepWhy:        "Detailed context\u200b",
		ExitCode:       10,
	}

	var textBuf bytes.Buffer
	if err := e.Render(&textBuf, false, false); err != nil {
		t.Fatalf("Render text: %v", err)
	}
	if !e.Rendered {
		t.Fatal("expected Rendered=true after Render")
	}
	out := textBuf.String()
	if !strings.Contains(out, "⚠ locksmith: Vault locked") || strings.ContainsRune(out, 0x1b) {
		t.Fatalf("unexpected rendered text: %q", out)
	}

	// RenderError must not duplicate an already-rendered FixForwardError.
	var dedupBuf bytes.Buffer
	if code := RenderError(&dedupBuf, e, RenderErrorOptions{}); code != 10 {
		t.Fatalf("RenderError code=%d, want 10", code)
	}
	if dedupBuf.Len() != 0 {
		t.Fatalf("expected zero duplicate output for already-rendered error, got %q", dedupBuf.String())
	}

	// JSON render preserves empty Tool and sanitizes controls.
	var jsonBuf bytes.Buffer
	if err := (&FixForwardError{Code: "C1", Summary: "err\x1b[0m", ExitCode: 1}).Render(&jsonBuf, true, false); err != nil {
		t.Fatalf("Render JSON: %v", err)
	}
	var dec FixForwardError
	if err := json.Unmarshal(jsonBuf.Bytes(), &dec); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if dec.Tool != "" || dec.Summary != "err" {
		t.Fatalf("unexpected JSON decode: %+v", dec)
	}
}

func TestRenderError_GenericAndSanitizers(t *testing.T) {
	var buf bytes.Buffer
	code := RenderError(&buf, errors.New("unknown flag: --bad"), RenderErrorOptions{})
	if code != 2 || !strings.Contains(buf.String(), "ERR_INVALID_USAGE") && !strings.Contains(buf.String(), "locksmith --help") {
		t.Fatalf("unexpected usage error output (code=%d): %q", code, buf.String())
	}
	if SanitizeTerminalText("ok\x1b]52;c;abc\x07\u202e") != "ok" {
		t.Fatalf("SanitizeTerminalText failed to strip OSC/bidi")
	}
	if SanitizeSingleLine("a\nb\tc") != "a b c" {
		t.Fatalf("SanitizeSingleLine unexpected: %q", SanitizeSingleLine("a\nb\tc"))
	}
	if ValidateRemediationToken("../evil") || !ValidateRemediationToken("locksmith-v2") {
		t.Fatal("ValidateRemediationToken contract failed")
	}
}
