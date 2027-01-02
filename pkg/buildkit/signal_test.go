package buildkit

import (
	"context"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestStartAndWaitDocker_NoGoroutineLeak(t *testing.T) {
	baseline := runtime.NumGoroutine()

	t.Run("normal exit", func(t *testing.T) {
		for i := 0; i < 5; i++ {
			opts := Options{
				CommandContext: func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
					return exec.CommandContext(ctx, "true")
				},
			}
			code, err := startAndWaitDocker(context.Background(), opts, "docker", nil, nil, nil)
			if err != nil || code != 0 {
				t.Fatalf("iteration %d failed: code=%d err=%v", i, code, err)
			}
		}
	})

	t.Run("start failure", func(t *testing.T) {
		opts := Options{
			CommandContext: func(ctx context.Context, _ string, _ ...string) *exec.Cmd {
				return exec.CommandContext(ctx, "/nonexistent-locksmith-buildkit-bin")
			},
		}
		code, err := startAndWaitDocker(context.Background(), opts, "/nonexistent-locksmith-buildkit-bin", nil, nil, nil)
		if err == nil || code != 1 {
			t.Fatalf("expected start failure (code=1, err!=nil), got code=%d err=%v", code, err)
		}
	})

	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.After(500 * time.Millisecond)
	for {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		select {
		case <-deadline:
			if got := runtime.NumGoroutine(); got > baseline+1 {
				t.Fatalf("goroutine leak detected: baseline=%d current=%d", baseline, got)
			}
			return
		case <-ticker.C:
		}
	}
}
