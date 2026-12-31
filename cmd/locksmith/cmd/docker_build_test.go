package cmd

import (
	"errors"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/buildkit"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
)

func TestDockerBuildCmdRegisteredAndNoArbitraryDockerBinFlag(t *testing.T) {
	root := NewRootCmd(NewApp(""))
	found := false
	for _, c := range root.Commands() {
		if c.Name() == "docker-build" {
			found = true
			if c.GroupID != GroupExecution {
				t.Fatalf("docker-build GroupID = %q, want %q", c.GroupID, GroupExecution)
			}
			if c.Flags().Lookup("secret") == nil {
				t.Fatalf("docker-build missing --secret flag")
			}
			if c.Flags().Lookup("buildx") == nil {
				t.Fatalf("docker-build missing --buildx flag")
			}
			if c.Flags().Lookup("docker-bin") != nil {
				t.Fatalf("SECURITY VIOLATION: --docker-bin flag must not be exposed on CLI")
			}
		}
	}
	if !found {
		t.Fatalf("docker-build command not registered on rootCmd")
	}
}

func TestMapBuildKitErrorExitCodes(t *testing.T) {
	app := NewApp("")
	// Even in --non-interactive mode, validation smuggling MUST exit 2 (not 82!)
	app.NonInteractive = true
	errSmug := mapBuildKitError(app, buildkit.ErrBuildArgSecretSmuggling, 2)
	var ffe *ux.FixForwardError
	if !errors.As(errSmug, &ffe) || ffe.ExitCode != 2 {
		t.Fatalf("expected FixForwardError exit 2 for smuggling, got %v", errSmug)
	}

	errMissingDocker := mapBuildKitError(app, buildkit.ErrDockerNotFound, 127)
	if !errors.As(errMissingDocker, &ffe) || ffe.ExitCode != 127 {
		t.Fatalf("expected FixForwardError exit 127 for missing docker, got %v", errMissingDocker)
	}

	// Only cold-cache / missing lease in --non-interactive maps to exit 82 (`locksmith step-up`)
	errCold := mapBuildKitError(app, buildkit.ErrSecretNotFoundOrUncached, 82)
	if !errors.As(errCold, &ffe) || ffe.ExitCode != 82 || ffe.RemediationCmd != "locksmith step-up" {
		t.Fatalf("expected FixForwardError exit 82 step-up for cold cache, got %v", errCold)
	}
}
