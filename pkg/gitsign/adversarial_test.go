package gitsign

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type zeroCommitReader struct {
	remaining int64
}

func (z *zeroCommitReader) Read(p []byte) (int, error) {
	if z.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.remaining {
		p = p[:z.remaining]
	}
	clear(p)
	z.remaining -= int64(len(p))
	return len(p), nil
}

func TestAdversarial_HandleGitSignOversizedStdin(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code, err := HandleGitInvocation([]string{"-bsau", "LS-TEST"}, &zeroCommitReader{remaining: maxGitCommitPayloadBytes + 1}, &stdout, &stderr, priv, &priv.PublicKey)
	if code == 0 || err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected non-zero exit and size limit error, got code=%d err=%v", code, err)
	}
}

func TestAdversarial_HandleGitVerifyOversizedFiles(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dir := t.TempDir()
	bigSig := filepath.Join(dir, "big.sig")
	okData := filepath.Join(dir, "ok.data")
	okSig := filepath.Join(dir, "ok.sig")
	bigData := filepath.Join(dir, "big.data")

	for _, tc := range []struct {
		name string
		path string
		size int64
	}{
		{name: "bigSig", path: bigSig, size: maxGitSigPayloadBytes + 1},
		{name: "okData", path: okData, size: 16},
		{name: "okSig", path: okSig, size: 16},
		{name: "bigData", path: bigData, size: maxGitCommitPayloadBytes + 1},
	} {
		f, err := os.Create(tc.path)
		if err != nil {
			t.Fatalf("create %s: %v", tc.name, err)
		}
		if err := f.Truncate(tc.size); err != nil {
			_ = f.Close()
			t.Fatalf("truncate %s: %v", tc.name, err)
		}
		_ = f.Close()
	}

	var stdout, stderr bytes.Buffer
	if code, err := HandleGitInvocation([]string{"--verify", bigSig, okData}, nil, &stdout, &stderr, priv, &priv.PublicKey); code == 0 || err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized sigFile rejection, got code=%d err=%v", code, err)
	}
	if code, err := HandleGitInvocation([]string{"--verify", okSig, bigData}, nil, &stdout, &stderr, priv, &priv.PublicKey); code == 0 || err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected oversized dataFile rejection, got code=%d err=%v", code, err)
	}
}

func TestAdversarial_HandleGitVerifyRejectsSymlink(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target.txt")
	if err := os.WriteFile(target, []byte("payload"), 0o600); err != nil {
		t.Fatalf("WriteFile target: %v", err)
	}
	okFile := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(okFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("WriteFile ok: %v", err)
	}
	symPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, symPath); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "symlink_sig", args: []string{"--verify", symPath, okFile}},
		{name: "symlink_data", args: []string{"--verify", okFile, symPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code, err := HandleGitInvocation(tc.args, nil, &stdout, &stderr, priv, &priv.PublicKey)
			if code == 0 || err == nil {
				t.Fatalf("expected symlink rejection, got code=%d err=%v", code, err)
			}
		})
	}
}
