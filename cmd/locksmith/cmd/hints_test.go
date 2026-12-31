package cmd

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func collectLiveTopLevelCommands() map[string]bool {
	root := NewRootCmd(NewApp(""))
	live := map[string]bool{"help": true, "completion": true}
	for _, c := range root.Commands() {
		live[c.Name()] = true
		for _, alias := range c.Aliases {
			live[alias] = true
		}
	}
	return live
}

func validateHintsInFile(t *testing.T, path, content string, liveTopLevel map[string]bool, remediationRe, quotedRe *regexp.Regexp) int {
	t.Helper()
	if strings.Contains(content, "locksmith session") {
		t.Errorf("%s contains forbidden nonexistent 'locksmith session' hint", path)
	}
	checked := 0
	for _, m := range remediationRe.FindAllStringSubmatch(content, -1) {
		rem := strings.TrimSpace(m[1])
		if !strings.HasPrefix(rem, "locksmith ") {
			continue
		}
		fields := strings.Fields(rem)
		if len(fields) < 2 || strings.HasPrefix(fields[1], "-") || strings.HasPrefix(fields[1], "<") {
			continue
		}
		checked++
		if !liveTopLevel[fields[1]] {
			t.Errorf("%s: RemediationCmd %q cites nonexistent locksmith subcommand %q", path, rem, fields[1])
		}
	}
	for _, m := range quotedRe.FindAllStringSubmatch(content, -1) {
		full, sub := m[0], m[1]
		if !strings.HasPrefix(full, "'") && !strings.HasPrefix(full, "`") {
			continue
		}
		checked++
		if !liveTopLevel[sub] {
			t.Errorf("%s: quoted hint %q cites nonexistent locksmith subcommand %q", path, full, sub)
		}
	}
	return checked
}

// TestFixForwardHintsResolveToLiveCommands enforces the RFC-2026-11-30-75 zero-ghost-hint invariant:
// every quoted `locksmith <subcmd>` hint across cmd/ and pkg/ MUST resolve to a live Cobra command
// or alias on rootCmd, and the removed ghost command `locksmith session` must never reappear.
func TestFixForwardHintsResolveToLiveCommands(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	quotedCmdRe := regexp.MustCompile("['\"`]locksmith\\s+([a-z][a-z0-9-]*)(?:\\s+([a-z][a-z0-9-]*))?")
	remediationLineRe := regexp.MustCompile(`RemediationCmd:\s*"([^"]+)"`)
	liveTopLevel := collectLiveTopLevelCommands()

	scanDirs := []string{
		filepath.Join(repoRoot, "cmd", "locksmith", "cmd"),
		filepath.Join(repoRoot, "pkg", "ux"),
		filepath.Join(repoRoot, "pkg", "migrate"),
		filepath.Join(repoRoot, "pkg", "locksmith"),
	}

	checkedCount := 0
	for _, dir := range scanDirs {
		walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return wErr
			}
			raw, rErr := os.ReadFile(path)
			if rErr != nil {
				return rErr
			}
			checkedCount += validateHintsInFile(t, path, string(raw), liveTopLevel, remediationLineRe, quotedCmdRe)
			return nil
		})
		if walkErr != nil {
			t.Fatalf("walk %s: %v", dir, walkErr)
		}
	}

	if checkedCount == 0 {
		t.Fatal("expected to validate at least one locksmith CLI hint across cmd/ and pkg/")
	}
}
