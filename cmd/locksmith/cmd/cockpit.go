package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

func newCockpitCmd(_ *App) *cobra.Command {
	var detach bool
	cmd := &cobra.Command{
		Use:     "cockpit",
		GroupID: GroupDiagnostics,
		Short:   "[Human-Interactive] Launch the Locksmith Cockpit desktop application",
		Long: `Launches the Locksmith Cockpit biometric credential control plane.
Looks for locksmith-cockpit on PATH, standard application directories,
or adjacent to the locksmith binary.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			cockpitPath, err := findCockpitBinary()
			if err != nil {
				return err
			}

			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			var execCtx context.Context
			if detach {
				// Detached cockpit must outlive the launcher CLI; do not cancel when cmd exits.
				execCtx = context.WithoutCancel(baseCtx)
			} else {
				var stop context.CancelFunc
				execCtx, stop = signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
				defer stop()
			}

			c := exec.CommandContext(execCtx, cockpitPath, args...)
			configureCmdLifecycle(c, 5*time.Second)
			c.Stdout = os.Stdout
			c.Stderr = os.Stderr
			c.Stdin = os.Stdin

			if detach {
				if err := c.Start(); err != nil {
					return fmt.Errorf("failed to start locksmith-cockpit: %w", err)
				}
				fmt.Printf("Started Locksmith Cockpit (PID %d)\n", c.Process.Pid)
				return nil
			}

			return c.Run()
		},
	}
	cmd.Flags().BoolVarP(&detach, "detach", "d", false, "Run Locksmith Cockpit detached in the background")
	return cmd
}

func findCockpitBinary() (string, error) {
	binName := "locksmith-cockpit"
	if runtime.GOOS == "windows" {
		binName = "locksmith-cockpit.exe"
	}

	// 1. Check PATH
	if p, err := exec.LookPath(binName); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath("locksmith-cockpit"); err == nil {
		return p, nil
	}

	// 2. Check adjacent to current executable
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, name := range []string{binName, "locksmith-cockpit"} {
			candidate := filepath.Join(dir, name)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate, nil
			}
		}
	}

	// 3. Check macOS .app bundle executable if on darwin
	if runtime.GOOS == "darwin" {
		home := os.Getenv("HOME")
		candidates := []string{
			"/Applications/Locksmith Cockpit.app/Contents/MacOS/locksmith-desktop",
			"/Applications/Locksmith Cockpit.app/Contents/MacOS/locksmith-cockpit",
			"/Applications/LocksmithCockpit.app/Contents/MacOS/locksmith-cockpit",
			filepath.Join(home, "Applications/Locksmith Cockpit.app/Contents/MacOS/locksmith-desktop"),
			filepath.Join(home, "Applications/Locksmith Cockpit.app/Contents/MacOS/locksmith-cockpit"),
			filepath.Join(home, "Applications/LocksmithCockpit.app/Contents/MacOS/locksmith-cockpit"),
		}
		for _, c := range candidates {
			if info, err := os.Stat(c); err == nil && !info.IsDir() {
				return c, nil
			}
		}
	}

	// 4. Check local development paths
	devCandidates := []string{
		"desktop/src-tauri/target/release/locksmith-desktop",
		"bin/locksmith-cockpit-darwin-arm64",
		"bin/locksmith-cockpit-darwin-amd64",
	}
	for _, c := range devCandidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}

	return "", fmt.Errorf("locksmith-cockpit not found on PATH or in /Applications.\nInstall via 'brew install bonjoski/tap/locksmith' or run 'make cockpit' in the development repository")
}

func configureCmdLifecycle(cmd *exec.Cmd, waitDelay time.Duration) {
	cmd.WaitDelay = waitDelay
	cmd.Cancel = func() error { return terminateCmdProcess(cmd.Process) }
}

func terminateCmdProcess(p *os.Process) error {
	if p == nil {
		return nil
	}
	if runtime.GOOS == "windows" {
		return p.Kill()
	}
	if err := p.Signal(syscall.SIGTERM); err != nil {
		if errors.Is(err, os.ErrProcessDone) {
			return err
		}
		return p.Kill()
	}
	return nil
}
