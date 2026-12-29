package ux

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error invariant.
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
	return sanitizeSingleLine(e.Summary)
}

func (e *FixForwardError) renderJSON(w io.Writer) error {
	sanitized := FixForwardError{
		Tool:           sanitizeSingleLine(e.Tool),
		Code:           sanitizeSingleLine(e.Code),
		EnvVar:         sanitizeSingleLine(e.EnvVar),
		Field:          sanitizeSingleLine(e.Field),
		Summary:        sanitizeSingleLine(e.Summary),
		RemediationCmd: sanitizeSingleLine(e.RemediationCmd),
		WhyOneLiner:    sanitizeSingleLine(e.WhyOneLiner),
		DeepWhy:        sanitizeTerminalText(e.DeepWhy),
		ExitCode:       e.ExitCode,
	}
	if len(e.References) > 0 {
		sanitized.References = make([]string, len(e.References))
		for i, ref := range e.References {
			sanitized.References[i] = sanitizeSingleLine(ref)
		}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(&sanitized)
}

func (e *FixForwardError) renderDeepWhy(w io.Writer, deepWhy string) error {
	if _, err := fmt.Fprintf(w, "\n  Deep Dive (--why):\n  %s\n", strings.ReplaceAll(deepWhy, "\n", "\n  ")); err != nil {
		return err
	}
	for _, ref := range e.References {
		if cleanRef := sanitizeSingleLine(ref); cleanRef != "" {
			if _, err := fmt.Fprintf(w, "  Ref:  %s\n", cleanRef); err != nil {
				return err
			}
		}
	}
	return nil
}

// Render writes machine-readable single-line JSON (--json), calm <=3-line default output,
// or full progressive-disclosure output (--why). All strings are ANSI/control-char sanitized.
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	e.Rendered = true
	if asJSON {
		return e.renderJSON(w)
	}
	tool := sanitizeSingleLine(e.Tool)
	if tool == "" {
		tool = "locksmith"
	}
	if _, err := fmt.Fprintf(w, "⚠ %s: %s\n", tool, sanitizeSingleLine(e.Summary)); err != nil {
		return err
	}
	if fix := sanitizeSingleLine(e.RemediationCmd); fix != "" {
		if _, err := fmt.Fprintf(w, "  Fix:  %s\n", fix); err != nil {
			return err
		}
	}
	deepWhy := strings.TrimSpace(sanitizeTerminalText(e.DeepWhy))
	if whyLine := formatWhyLine(sanitizeSingleLine(e.WhyOneLiner), deepWhy, showWhy); whyLine != "" {
		if _, err := fmt.Fprintf(w, "  Why:  %s\n", whyLine); err != nil {
			return err
		}
	}
	if showWhy && deepWhy != "" {
		return e.renderDeepWhy(w, deepWhy)
	}
	return nil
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
	var ffe *FixForwardError
	if errors.As(err, &ffe) {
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
	msg := sanitizeSingleLine(err.Error())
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

func formatWhyLine(why, deepWhy string, showWhy bool) string {
	if why == "" && (showWhy || deepWhy == "") {
		return ""
	}
	if !showWhy && deepWhy != "" {
		if why != "" {
			return fmt.Sprintf("%s (re-run with --why for details)", why)
		}
		return "Re-run with --why for details."
	}
	return why
}

var remediationTokenRe = regexp.MustCompile(`^[a-zA-Z0-9@._/-]+$`)

// ValidateRemediationToken restricts interpolated CLI tokens to a strict ASCII allowlist.
func ValidateRemediationToken(token string) bool {
	if token == "" || len(token) > 214 {
		return false
	}
	if !remediationTokenRe.MatchString(token) {
		return false
	}
	if strings.HasPrefix(token, "-") || strings.HasPrefix(token, "/") || strings.HasSuffix(token, "/") {
		return false
	}
	if strings.Contains(token, "..") || strings.Contains(token, "//") {
		return false
	}
	return true
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/SOS/PM/APC, C0/C1 controls, DEL, and bidi overrides.
func SanitizeTerminalText(s string) string {
	return sanitizeTerminalText(s)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return sanitizeSingleLine(s)
}

func sanitizeSingleLine(s string) string {
	clean := sanitizeTerminalText(s)
	clean = strings.ReplaceAll(clean, "\n", " ")
	clean = strings.ReplaceAll(clean, "\t", " ")
	return strings.TrimSpace(clean)
}

func skipCSI(runes []rune, i int) int {
	for i < len(runes) {
		if runes[i] >= 0x40 && runes[i] <= 0x7e {
			return i
		}
		i++
	}
	return i
}

func skipStringSeq(runes []rune, i int) int {
	for i < len(runes) {
		if runes[i] == 0x07 || runes[i] == 0x9c {
			return i
		}
		if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == '\\' {
			return i + 1
		}
		i++
	}
	return i
}

func skipEscSeq(runes []rune, i int) int {
	if i+1 >= len(runes) {
		return len(runes)
	}
	switch runes[i+1] {
	case '[':
		return skipCSI(runes, i+2)
	case ']', 'P', 'X', '^', '_':
		return skipStringSeq(runes, i+2)
	default:
		i++
		for i < len(runes) && runes[i] >= 0x20 && runes[i] <= 0x2f {
			i++
		}
		return i
	}
}

func isC1StringIntro(r rune) bool {
	return r == 0x9d || r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f
}

func isAllowedTerminalRune(r rune) bool {
	if r == '\n' || r == '\t' {
		return true
	}
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return false
	}
	if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
		return false
	}
	return true
}

func sanitizeTerminalText(s string) string {
	runes := []rune(s)
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == 0x1b {
			i = skipEscSeq(runes, i)
			continue
		}
		if r == 0x9b {
			i = skipCSI(runes, i+1)
			continue
		}
		if isC1StringIntro(r) {
			i = skipStringSeq(runes, i+1)
			continue
		}
		if isAllowedTerminalRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
