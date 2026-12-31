package cmd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func assertNoGoroutineLeak(t *testing.T, label string, baseline int) {
	t.Helper()
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseline {
		t.Errorf("goroutine leak after %s: baseline=%d current=%d", label, baseline, got)
	}
}

func testCAContainerExportRenewCancel(t *testing.T, tempHome string) {
	t.Helper()
	baseline := runtime.NumGoroutine()
	exportDir := filepath.Join(tempHome, "export-renew")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{
		"ca", "container-export",
		"--out-dir", exportDir,
		"--format", "docker",
		"--name", "workload",
		"--renew",
	})
	defer func() { caExportRenew = false }()

	caContainerExportCmd.SetContext(ctx)
	defer caContainerExportCmd.SetContext(nil)

	done := make(chan error, 1)
	go func() {
		done <- rootCmd.ExecuteContext(ctx)
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on ca container-export --renew cancel, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ca container-export --renew to exit on context cancel")
	}

	assertNoGoroutineLeak(t, "container-export --renew cancel", baseline)
}

func testCAServeSpiffePreCancelled(t *testing.T) {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "locksmith-ca-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(sockDir)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_ = caServeSpiffeCmd.Flags().Set("help", "false")
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{
		"ca", "serve-spiffe",
		"--socket", filepath.Join(sockDir, "w.sock"),
	})

	caServeSpiffeCmd.SetContext(ctx)
	defer caServeSpiffeCmd.SetContext(nil)

	err = rootCmd.ExecuteContext(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for pre-cancelled ca serve-spiffe, got %v", err)
	}
}

func testCAServeSpiffeCancel(t *testing.T) {
	t.Helper()
	baseline := runtime.NumGoroutine()
	sockDir, err := os.MkdirTemp("", "locksmith-ca-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(sockDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_ = caServeSpiffeCmd.Flags().Set("help", "false")
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	sockPath := filepath.Join(sockDir, "w.sock")
	rootCmd.SetArgs([]string{
		"ca", "serve-spiffe",
		"--socket", sockPath,
	})

	caServeSpiffeCmd.SetContext(ctx)
	defer caServeSpiffeCmd.SetContext(nil)

	done := make(chan error, 1)
	go func() {
		done <- rootCmd.ExecuteContext(ctx)
	}()

	bindDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(bindDeadline) {
		if _, statErr := os.Stat(sockPath); statErr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on ca serve-spiffe cancel, got %v (output=%s)", err, buf.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ca serve-spiffe to exit on context cancel")
	}

	assertNoGoroutineLeak(t, "ca serve-spiffe cancel", baseline)
}

func TestCASignalContextCancellation(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)
	t.Setenv("USERPROFILE", tempHome)

	// Warm up os/signal dispatcher before taking goroutine baseline.
	_, warmStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	warmStop()

	// Initialize CA in tempHome.
	outBuf, errBuf := setupTest()
	rootCmd.SetArgs([]string{"ca", "init", "--days", "30"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("ca init failed: %v (out=%s err=%s)", err, outBuf.String(), errBuf.String())
	}

	t.Run("ca container-export --renew cancels cleanly on ctx cancel", func(t *testing.T) {
		testCAContainerExportRenewCancel(t, tempHome)
	})
	t.Run("ca serve-spiffe pre-cancelled ctx short-circuits", testCAServeSpiffePreCancelled)
	t.Run("ca serve-spiffe cancels cleanly on ctx cancel", testCAServeSpiffeCancel)
}
