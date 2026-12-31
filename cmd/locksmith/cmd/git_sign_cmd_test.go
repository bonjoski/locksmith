package cmd

import (
	"strings"
	"testing"
)

func TestGitSignCLI(t *testing.T) {
	env := newTestEnv()
	if err := env.exec("git-sign", "--help"); err != nil {
		t.Fatalf("git-sign --help failed: %v", err)
	}

	if !strings.Contains(env.out.String(), "gpg.program") {
		t.Errorf("expected gpg.program in git-sign help output: %s", env.out.String())
	}
}
