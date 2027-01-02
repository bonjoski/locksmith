package ux

import (
	"errors"
	"io"
	"strings"

	kitux "github.com/bonjoski/kit/ux"
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error invariant via github.com/bonjoski/kit/ux.
type FixForwardError struct {
	Tool           string   `json:"tool"`
	Code           string   `json:"code"`
	EnvVar         string   `json:"env_var,omitempty"`
	Field          string   `json:"field,omitempty"`
	Summary        string   `json:"summary"`
	RemediationCmd string   `json:"remediation_cmd"`
	WhyOneLiner    string   `json:"why"`
	DeepWhy        string   `json:"deep_why,omitempty"`
	References     []string `json:"references,omitempty"`
	ExitCode       int      `json:"exit_code"`
	Rendered       bool     `json:"-"`
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return SanitizeSingleLine(e.Summary)
}

// Render writes machine-readable single-line JSON (--json), calm <=3-line default output,
// or full progressive-disclosure output (--why). All strings are ANSI/control-char sanitized.
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	e.Rendered = true
	tool := e.Tool
	if !asJSON && SanitizeSingleLine(tool) == "" {
		tool = "locksmith"
	}
	ke := kitux.FixForwardError{
		Tool:           tool,
		Code:           e.Code,
		EnvVar:         e.EnvVar,
		Field:          e.Field,
		Summary:        e.Summary,
		RemediationCmd: e.RemediationCmd,
		WhyOneLiner:    e.WhyOneLiner,
		DeepWhy:        e.DeepWhy,
		References:     e.References,
		ExitCode:       e.ExitCode,
	}
	return ke.Render(w, asJSON, showWhy)
}

// RenderErrorOptions controls UB-CLI-v2 error rendering.
type RenderErrorOptions struct {
	AsJSON  bool
	ShowWhy bool
	Quiet   bool
}

// RenderError renders any CLI error using the UB-CLI-v2 FixForwardError format
// (strict JSON when AsJSON is true, or <=3 calm lines to w otherwise) and returns
// the canonical process exit code. Already-rendered FixForwardErrors are not duplicated.
func RenderError(w io.Writer, err error, opts RenderErrorOptions) int {
	if err == nil {
		return 0
	}
	if ffe, ok := errors.AsType[*FixForwardError](err); ok {
		code := ffe.ExitCode
		if code == 0 {
			code = 1
		}
		if !ffe.Rendered && w != nil {
			if rErr := ffe.Render(w, opts.AsJSON, opts.ShowWhy); rErr != nil {
				return code
			}
		}
		return code
	}

	wrapped := wrapAsFixForward(err)
	if w != nil {
		if rErr := wrapped.Render(w, opts.AsJSON, opts.ShowWhy); rErr != nil {
			return wrapped.ExitCode
		}
	}
	return wrapped.ExitCode
}

func wrapAsFixForward(err error) *FixForwardError {
	msg := SanitizeSingleLine(err.Error())
	lower := strings.ToLower(msg)
	if isUsageErrorMessage(lower) {
		return &FixForwardError{
			Tool:           "locksmith",
			Code:           "ERR_INVALID_USAGE",
			Summary:        msg,
			RemediationCmd: "locksmith --help",
			WhyOneLiner:    "Run 'locksmith <command> --help' to inspect valid commands, arguments, and flags.",
			ExitCode:       2,
		}
	}
	return &FixForwardError{
		Tool:           "locksmith",
		Code:           "ERR_COMMAND_FAILED",
		Summary:        msg,
		RemediationCmd: "locksmith doctor",
		WhyOneLiner:    "Run 'locksmith doctor' to inspect local vault health or re-run with --why.",
		ExitCode:       1,
	}
}

func isUsageErrorMessage(lower string) bool {
	usageFragments := []string{
		"unknown flag",
		"unknown shorthand flag",
		"unknown command",
		"flag needs an argument",
		"invalid argument",
		"accepts ",
		"requires at least",
		"requires at most",
		"required flag",
	}
	for _, frag := range usageFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	return false
}

// ValidateRemediationToken restricts interpolated CLI tokens to a strict ASCII allowlist.
func ValidateRemediationToken(token string) bool {
	return kitux.ValidateRemediationToken(token)
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/SOS/PM/APC, C0/C1 controls, DEL, and bidi overrides.
func SanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}

func sanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}

func sanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}
