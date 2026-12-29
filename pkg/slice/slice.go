package slice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"unsafe"
)

// Slice represents an ephemeral in-memory secret slice backed by an anonymous descriptor.
type Slice interface {
	// FD returns the underlying operating system file descriptor.
	FD() uintptr
	// File returns the *os.File handle for passing to exec.Cmd.ExtraFiles.
	File() *os.File
	// Close releases descriptor resources.
	Close() error
	// ReadAll reads all bytes currently available in the slice.
	ReadAll() ([]byte, error)
}

// ExplicitBzero overwrites the given byte slice with zeroes in a manner that
// prevents compiler dead-store elimination (DSE).
//
//go:noinline
func ExplicitBzero(b []byte) {
	if len(b) == 0 {
		return
	}
	ptr := (*byte)(unsafe.Pointer(&b[0]))
	for i := 0; i < len(b); i++ {
		*(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(ptr)) + uintptr(i))) = 0
	}
	// Force the runtime to treat the memory as live and used
	runtime.KeepAlive(ptr)
	runtime.KeepAlive(b)
}

// Zeroize is an alias for ExplicitBzero.
func Zeroize(b []byte) {
	ExplicitBzero(b)
}

// AuthZeroizeHook provides an active memory zeroization mechanism that
// wipes credential slices from memory once an authentication handshake completes.
type AuthZeroizeHook struct {
	mu       sync.RWMutex
	data     []byte
	once     sync.Once
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

// NewAuthZeroizeHook wraps credential bytes with an active zeroization hook.
func NewAuthZeroizeHook(data []byte) *AuthZeroizeHook {
	return &AuthZeroizeHook{
		data:   data,
		stopCh: make(chan struct{}),
	}
}

// HandshakeComplete triggers immediate active memory zeroization of the credential slice.
func (h *AuthZeroizeHook) HandshakeComplete() {
	if h == nil {
		return
	}
	defer func() {
		h.stopOnce.Do(func() {
			if h.stopCh != nil {
				close(h.stopCh)
			}
		})
	}()
	h.once.Do(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		ExplicitBzero(h.data)
	})
}

// Cancel stops any background handshake waiter, immediately zeroizes the credential slice,
// and waits for the waiter goroutine to exit.
func (h *AuthZeroizeHook) Cancel() {
	if h == nil {
		return
	}
	h.HandshakeComplete()
	h.wg.Wait()
}

// IsZeroized reports whether all bytes in the credential slice are zero.
func (h *AuthZeroizeHook) IsZeroized() bool {
	if h == nil {
		return true
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if len(h.data) == 0 {
		return true
	}
	for _, b := range h.data {
		if b != 0 {
			return false
		}
	}
	return true
}

// MaxSliceBytes caps the maximum secret payload read from a slice descriptor (16 MiB).
const MaxSliceBytes int64 = 16 * 1024 * 1024

// ErrSliceTooLarge indicates a slice descriptor exceeded MaxSliceBytes.
var ErrSliceTooLarge = errors.New("slice payload exceeds maximum allowed size")

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		if len(data) > 0 {
			ExplicitBzero(data)
		}
		return nil, err
	}
	if int64(len(data)) > limit {
		ExplicitBzero(data)
		return nil, fmt.Errorf("%w (%d bytes)", ErrSliceTooLarge, limit)
	}
	return data, nil
}

// ReadSlice reads all bytes from the provided file descriptor (e.g. FD 3), bounded by MaxSliceBytes.
func ReadSlice(fd uintptr) ([]byte, error) {
	f := os.NewFile(fd, "locksmith_slice")
	if f == nil {
		return nil, fmt.Errorf("invalid file descriptor: %d", fd)
	}
	defer f.Close()
	return readBounded(f, MaxSliceBytes)
}

// ConsumeSlice reads the secret from the designated file descriptor and returns
// the raw secret bytes along with an AuthZeroizeHook to wipe the secret from RAM
// as soon as the client or agent finishes its authentication handshake.
func ConsumeSlice(fd uintptr) ([]byte, *AuthZeroizeHook, error) {
	data, err := ReadSlice(fd)
	if err != nil {
		return nil, nil, err
	}
	hook := NewAuthZeroizeHook(data)
	return data, hook, nil
}

// ZeroizeOnHandshakeContext listens on handshakeDone and immediately zeroizes
// the credential slice in place (without synchronizing caller reads) when handshakeDone
// closes, ctx is cancelled, or hook.Cancel()/hook.HandshakeComplete() is called.
// Passing a nil or already-cancelled ctx zeroizes synchronously before returning.
// If ctx is non-cancellable and handshakeDone may never close, callers must defer hook.Cancel().
func ZeroizeOnHandshakeContext(ctx context.Context, data []byte, handshakeDone <-chan struct{}) *AuthZeroizeHook {
	hook := NewAuthZeroizeHook(data)
	if ctx == nil || ctx.Err() != nil {
		hook.HandshakeComplete()
		return hook
	}
	hook.wg.Add(1)
	go func() {
		defer hook.wg.Done()
		select {
		case <-handshakeDone:
			hook.HandshakeComplete()
		case <-ctx.Done():
			hook.HandshakeComplete()
		case <-hook.stopCh:
		}
	}()
	return hook
}

// ZeroizeOnHandshake listens on the handshakeDone channel and immediately zeroizes
// the credential slice when the handshake completes or hook.Cancel()/hook.HandshakeComplete() is called.
func ZeroizeOnHandshake(data []byte, handshakeDone <-chan struct{}) *AuthZeroizeHook {
	hook := NewAuthZeroizeHook(data)
	hook.wg.Add(1)
	go func() {
		defer hook.wg.Done()
		select {
		case <-handshakeDone:
			hook.HandshakeComplete()
		case <-hook.stopCh:
		}
	}()
	return hook
}

// connZeroizeWrapper wraps a net.Conn to automatically trigger zeroization of
// the credential slice after the first read/write (e.g., handshake completion).
type connZeroizeWrapper struct {
	net.Conn
	hook *AuthZeroizeHook
}

func (c *connZeroizeWrapper) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil && c.hook != nil {
		c.hook.HandshakeComplete()
	}
	return n, err
}

func (c *connZeroizeWrapper) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil && c.hook != nil {
		c.hook.HandshakeComplete()
	}
	return n, err
}

// WrapConnWithZeroizeHook wraps an active network connection and automatically
// zeroes the secret slice when network I/O (such as a TLS/auth handshake) occurs.
func WrapConnWithZeroizeHook(conn net.Conn, secret []byte) net.Conn {
	return &connZeroizeWrapper{
		Conn: conn,
		hook: NewAuthZeroizeHook(secret),
	}
}
