package spiffe_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/ca"
	"github.com/bonjoski/locksmith/v2/pkg/spiffe"
)

func TestWorkloadServerStartStopRace(t *testing.T) {
	rootCA, err := ca.GenerateRootCA("Sovereign Root", "Locksmith Org", 30)
	if err != nil {
		t.Fatalf("GenerateRootCA failed: %v", err)
	}
	pol := &spiffe.Policy{}

	t.Run("stop before start aborts bind cleanly", func(t *testing.T) {
		dir, err := os.MkdirTemp("", "spiffe-race-*")
		if err != nil {
			t.Fatalf("MkdirTemp failed: %v", err)
		}
		defer os.RemoveAll(dir)

		sockPath := filepath.Join(dir, "w.sock")
		ws, err := spiffe.NewWorkloadServer(spiffe.ServerConfig{
			SocketPath:  sockPath,
			TrustDomain: "bonjoski.local",
			Policy:      pol,
			CA:          rootCA,
		})
		if err != nil {
			t.Fatalf("NewWorkloadServer failed: %v", err)
		}

		stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := ws.Stop(stopCtx); err != nil {
			t.Fatalf("Stop failed: %v", err)
		}

		if err := ws.Start(); !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("expected http.ErrServerClosed on Start after Stop, got %v", err)
		}
	})

	t.Run("concurrent start and stop", func(t *testing.T) {
		for i := 0; i < 10; i++ {
			dir, err := os.MkdirTemp("", "spiffe-race-*")
			if err != nil {
				t.Fatalf("MkdirTemp failed: %v", err)
			}
			sockPath := filepath.Join(dir, "w.sock")

			ws, err := spiffe.NewWorkloadServer(spiffe.ServerConfig{
				SocketPath:  sockPath,
				TrustDomain: "bonjoski.local",
				Policy:      pol,
				CA:          rootCA,
			})
			if err != nil {
				_ = os.RemoveAll(dir)
				t.Fatalf("NewWorkloadServer failed: %v", err)
			}

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				err := ws.Start()
				if err != nil && !errors.Is(err, http.ErrServerClosed) {
					t.Errorf("iteration %d: unexpected Start error: %v", i, err)
				}
			}()
			go func() {
				defer wg.Done()
				stopCtx, cancel := context.WithTimeout(context.Background(), time.Second)
				defer cancel()
				_ = ws.Stop(stopCtx)
			}()
			wg.Wait()
			_ = os.RemoveAll(dir)
		}
	})
}
