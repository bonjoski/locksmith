package cmd

import (
	"os"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/stepup"
)

// App holds per-invocation CLI state, dependencies, and persistent flags.
type App struct {
	Locksmith *locksmith.Locksmith
	Config    *locksmith.Config
	Version   string

	// Persistent flags shared across all subcommands.
	JSONOutput     bool
	Quiet          bool
	NonInteractive bool
	ShowWhy        bool
	BiometricReqs  bool

	// Injectable hooks for tests and build-tag harnesses.
	InitTestHarness     func(*App) bool
	ExitFunc            func(int)
	StepUpAuthenticator stepup.BiometricAuthenticator
}

// NewApp creates an App instance wired with production defaults.
func NewApp(version string) *App {
	v := version
	if v == "" {
		v = locksmith.Version
	}
	return &App{
		Version:         v,
		InitTestHarness: defaultInitTestHarness,
		ExitFunc:        os.Exit,
	}
}
