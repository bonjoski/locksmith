package cmd

import (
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
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(500 * time.Millisecond)
	for {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		select {
		case <-deadline:
			if got := runtime.NumGoroutine(); got > baseline {
				t.Errorf("goroutine leak after %s: baseline=%d current=%d", label, baseline, got)
			}
			return
		case <-ticker.C:
		}
	}
}

func testCAContainerExportRenewCancel(t *testing.T, env *testEnv, tempHome string) {
	t.Helper()
	baseline := runtime.NumGoroutine()
	exportDir := filepath.Join(tempHome, "export-renew")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env.resetCmd()
	env.root.SetArgs([]string{
		"ca", "container-export",
		"--out-dir", exportDir,
		"--format", "docker",
		"--name", "workload",
		"--renew",
	})

	done := make(chan error, 1)
	go func() {
		done <- env.root.ExecuteContext(ctx)
	}()

	// Wait for initial export artifact before cancelling the renew loop.
	exportTicker := time.NewTicker(10 * time.Millisecond)
	exportDeadline := time.After(2 * time.Second)
waitExport:
	for {
		if _, err := os.Stat(filepath.Join(exportDir, "tls.crt")); err == nil {
			break
		}
		select {
		case <-exportDeadline:
			break waitExport
		case <-exportTicker.C:
		}
	}
	exportTicker.Stop()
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

func testCAServeSpiffePreCancelled(t *testing.T, env *testEnv) {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "locksmith-ca-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(sockDir)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	env.resetCmd()
	env.root.SetArgs([]string{
		"ca", "serve-spiffe",
		"--socket", filepath.Join(sockDir, "w.sock"),
	})

	err = env.root.ExecuteContext(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for pre-cancelled ca serve-spiffe, got %v", err)
	}
}

func testCAServeSpiffeCancel(t *testing.T, env *testEnv) {
	t.Helper()
	baseline := runtime.NumGoroutine()
	sockDir, err := os.MkdirTemp("", "locksmith-ca-test-*")
	if err != nil {
		t.Fatalf("MkdirTemp failed: %v", err)
	}
	defer os.RemoveAll(sockDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	env.resetCmd()
	sockPath := filepath.Join(sockDir, "w.sock")
	env.root.SetArgs([]string{
		"ca", "serve-spiffe",
		"--socket", sockPath,
	})

	done := make(chan error, 1)
	go func() {
		done <- env.root.ExecuteContext(ctx)
	}()

	bindTicker := time.NewTicker(10 * time.Millisecond)
	bindDeadline := time.After(2 * time.Second)
waitBind:
	for {
		if _, statErr := os.Stat(sockPath); statErr == nil {
			break
		}
		select {
		case <-bindDeadline:
			break waitBind
		case <-bindTicker.C:
		}
	}
	bindTicker.Stop()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on ca serve-spiffe cancel, got %v (output=%s)", err, env.out.String())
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
	env := newTestEnv()
	if err := env.exec("ca", "init", "--days", "30"); err != nil {
		t.Fatalf("ca init failed: %v (out=%s err=%s)", err, env.out.String(), env.err.String())
	}

	t.Run("ca container-export --renew cancels cleanly on ctx cancel", func(t *testing.T) {
		testCAContainerExportRenewCancel(t, env, tempHome)
	})
	t.Run("ca serve-spiffe pre-cancelled ctx short-circuits", func(t *testing.T) {
		testCAServeSpiffePreCancelled(t, env)
	})
	t.Run("ca serve-spiffe cancels cleanly on ctx cancel", func(t *testing.T) {
		testCAServeSpiffeCancel(t, env)
	})
}
