//go:build !windows

package slice

import (
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
)

func TestAdversarial_ReadSlicePipeRejectsOversized(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer r.Close()
	dupFD, err := syscall.Dup(int(r.Fd()))
	if err != nil {
		_ = w.Close()
		t.Fatalf("syscall.Dup: %v", err)
	}
	go func() {
		defer w.Close()
		_, _ = io.Copy(w, &oversizedSliceReader{remaining: MaxSliceBytes + 1024})
	}()
	if _, err := ReadSlice(uintptr(dupFD)); !errors.Is(err, ErrSliceTooLarge) {
		t.Fatalf("expected ErrSliceTooLarge from ReadSlice, got %v", err)
	}
}
