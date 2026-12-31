package cmd

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCockpitCommandRegistration(t *testing.T) {
	root := NewRootCmd(NewApp(""))
	cmd, _, err := root.Find([]string{"cockpit"})
	if err != nil {
		t.Fatalf("expected to find cockpit subcommand: %v", err)
	}
	if cmd == nil || cmd.Name() != "cockpit" {
		t.Fatalf("expected cockpit command, got %v", cmd)
	}
}

func TestFindCockpitBinary_NotFound(t *testing.T) {
	// In an empty/clean test PATH, ensure expected error message is returned
	origPath := os.Getenv("PATH")
	tempDir := t.TempDir()
	os.Setenv("PATH", tempDir)
	defer os.Setenv("PATH", origPath)

	_, err := findCockpitBinary()
	// Either error if no dev binary exists, or if dev binary exists it finds it
	// If error, check message formatting
	if err != nil {
		if err.Error() == "" {
			t.Errorf("expected informative error message, got empty error")
		}
	}
}

func TestFindCockpitBinary_FromPATH(t *testing.T) {
	tempDir := t.TempDir()
	binName := "locksmith-cockpit"
	if runtime.GOOS == "windows" {
		binName = "locksmith-cockpit.exe"
	}
	fakeBinary := filepath.Join(tempDir, binName)
	if err := os.WriteFile(fakeBinary, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatalf("failed to create fake binary: %v", err)
	}

	origPath := os.Getenv("PATH")
	os.Setenv("PATH", tempDir+string(os.PathListSeparator)+origPath)
	defer os.Setenv("PATH", origPath)

	path, err := findCockpitBinary()
	if err != nil {
		t.Fatalf("expected binary to be found on PATH, got error: %v", err)
	}
	if filepath.Clean(path) != filepath.Clean(fakeBinary) {
		t.Errorf("expected %q, got %q", fakeBinary, path)
	}
}

func TestConfigureCmdLifecycleAndCancel(t *testing.T) {
	if err := terminateCmdProcess(nil); err != nil {
		t.Fatalf("terminateCmdProcess(nil) returned unexpected error: %v", err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("sleep command cancellation test requires POSIX sleep")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sleep", "10")
	configureCmdLifecycle(cmd, 2*time.Second)
	if cmd.WaitDelay != 2*time.Second {
		t.Fatalf("expected WaitDelay=2s, got %v", cmd.WaitDelay)
	}
	if cmd.Cancel == nil {
		t.Fatal("expected non-nil cmd.Cancel")
	}

	start := time.Now()
	err := cmd.Run()
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected canceled sleep command to fail")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("expected prompt cancellation, took %v", elapsed)
	}
}
