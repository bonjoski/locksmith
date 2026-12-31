//go:build !windows

package gitsign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAdversarial_HandleGitVerifyRejectsFIFO(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "evil.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}

	okPath := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(okPath, []byte("placeholder"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "sig_fifo", args: []string{"--verify", fifoPath, okPath}},
		{name: "data_fifo", args: []string{"--verify", okPath, fifoPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type result struct {
				code int
				err  error
			}
			done := make(chan result, 1)
			go func() {
				var stdout, stderr bytes.Buffer
				code, err := HandleGitInvocation(tc.args, nil, &stdout, &stderr, priv, &priv.PublicKey)
				done <- result{code: code, err: err}
			}()

			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()

			select {
			case res := <-done:
				if res.code == 0 || res.err == nil || !strings.Contains(res.err.Error(), "not a regular file") {
					t.Fatalf("expected non-regular file rejection, got code=%d err=%v", res.code, res.err)
				}
			case <-timer.C:
				t.Fatalf("HandleGitInvocation blocked on FIFO (%s)", tc.name)
			}
		})
	}
}

func TestAdversarial_HandleGitVerifyRejectsSymlinkELOOP(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("payload"), 0o600); err != nil {
		t.Fatalf("WriteFile target: %v", err)
	}
	okPath := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(okPath, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile ok: %v", err)
	}
	symPath := filepath.Join(dir, "evil.link")
	if err := os.Symlink(target, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "symlink_sig", args: []string{"--verify", symPath, okPath}},
		{name: "symlink_data", args: []string{"--verify", okPath, symPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code, err := HandleGitInvocation(tc.args, nil, &stdout, &stderr, priv, &priv.PublicKey)
			if code == 0 || !errors.Is(err, syscall.ELOOP) {
				t.Fatalf("expected ELOOP symlink rejection, got code=%d err=%v", code, err)
			}
		})
	}
}
