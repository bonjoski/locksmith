package locksmith

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/protocol"
)

func socketReady(sockPath string) bool {
	fi, err := os.Lstat(sockPath)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return fi.Mode().Perm() == 0600
}

func startBackpressureDaemon(t *testing.T, maxConns int, readTimeout, writeTimeout time.Duration) (*DaemonServer, string, func()) {
	t.Helper()
	tmpDir, err := os.MkdirTemp("", "lkbp-*")
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "lk.sock")
	srv := NewDaemonServer(nil, sockPath).
		WithMaxConns(maxConns).
		WithTimeouts(readTimeout, writeTimeout)

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe(ctx)
	}()

	// Wait for the 0600 socket without dialing a throwaway connection that could transiently occupy a connSem slot.
	deadline := time.Now().Add(2 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if socketReady(sockPath) {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		cancel()
		_ = srv.Close()
		_ = os.RemoveAll(tmpDir)
		t.Fatalf("locksmith daemon did not start in time")
	}

	return srv, sockPath, func() {
		cancel()
		_ = srv.Close()
		select {
		case <-errCh:
		case <-time.After(2 * time.Second):
		}
		_ = os.RemoveAll(tmpDir)
	}
}

func holdPartialConns(t *testing.T, sockPath string, count int) []net.Conn {
	t.Helper()
	held := make([]net.Conn, 0, count)
	for i := 0; i < count; i++ {
		c, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			for _, h := range held {
				_ = h.Close()
			}
			t.Fatalf("dial held %d: %v", i, err)
		}
		if _, err := c.Write([]byte("{")); err != nil {
			_ = c.Close()
			for _, h := range held {
				_ = h.Close()
			}
			t.Fatalf("write held %d: %v", i, err)
		}
		held = append(held, c)
	}
	return held
}

func waitForSaturation(t *testing.T, srv *DaemonServer, sockPath string, maxConns int, ping []byte) {
	t.Helper()
	probeDeadline := time.Now().Add(time.Second)
	for {
		beforeProbe := srv.RejectedConns()
		if probe, err := net.DialTimeout("unix", sockPath, time.Second); err == nil {
			_ = probe.SetDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = probe.Write(ping)
			_, _ = bufio.NewReader(probe).ReadString('\n')
			_ = probe.Close()
		}
		if srv.RejectedConns() > beforeProbe {
			return
		}
		if time.Now().After(probeDeadline) {
			t.Fatalf("daemon did not saturate at maxConns=%d", maxConns)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func runPingBurst(sockPath string, burstSize int, ping []byte) (int, []string) {
	var wg sync.WaitGroup
	results := make(chan string, burstSize)
	for i := 0; i < burstSize; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("unix", sockPath, time.Second)
			if err != nil {
				results <- ""
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = c.Write(ping)
			line, rErr := bufio.NewReader(c).ReadString('\n')
			if rErr != nil {
				results <- ""
				return
			}
			results <- line
		}()
	}
	wg.Wait()
	close(results)

	shedClients := 0
	var unexpected []string
	for line := range results {
		if line == "" {
			shedClients++
		} else {
			unexpected = append(unexpected, line)
		}
	}
	return shedClients, unexpected
}

func waitForDaemonPong(t *testing.T, sockPath string, ping []byte) {
	t.Helper()
	recoverDeadline := time.Now().Add(time.Second)
	for {
		c, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("recovery dial: %v", err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write(ping)
		line, rErr := bufio.NewReader(c).ReadString('\n')
		_ = c.Close()
		if rErr == nil && strings.Contains(line, `"PONG"`) {
			return
		}
		if time.Now().After(recoverDeadline) {
			t.Fatalf("daemon did not recover after releasing slots: %v", rErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDaemonServer_OverloadRejectionBurst(t *testing.T) {
	const (
		maxConns  = 4
		burstSize = 12
	)
	srv, sockPath, cleanup := startBackpressureDaemon(t, maxConns, 2*time.Second, 2*time.Second)
	defer cleanup()

	// Pin all 4 handler slots by sending an incomplete JSON token so each handler blocks inside Decode.
	held := holdPartialConns(t, sockPath, maxConns)
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	// Wait deterministically until a probe connection is rejected by the semaphore cap
	// (checking RejectedConns so a client-side reset/race never falsely exits the loop).
	ping := []byte(`{"action":"ping"}`)
	waitForSaturation(t, srv, sockPath, maxConns, ping)
	before := srv.RejectedConns()

	// Burst N=12 extra concurrent clients (16 total >= N=8+): every excess connection must shed immediately.
	shedClients, unexpected := runPingBurst(sockPath, burstSize, ping)
	if shedClients != burstSize {
		t.Fatalf("expected all %d burst clients rejected, got %d (unexpected responses=%v)", burstSize, shedClients, unexpected)
	}
	if got := srv.RejectedConns() - before; got < burstSize {
		t.Fatalf("expected at least %d newly rejected connections, got %d", burstSize, got)
	}

	// Release held slots and verify recovery with a clean ping.
	for _, c := range held {
		_ = c.Close()
	}
	held = nil
	waitForDaemonPong(t, sockPath, ping)
}

func TestDaemonServer_SlowReadDeadlineExpires(t *testing.T) {
	const readTimeout = 120 * time.Millisecond
	_, sockPath, cleanup := startBackpressureDaemon(t, 1, readTimeout, 500*time.Millisecond)
	defer cleanup()

	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("{")); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
		t.Fatalf("expected slow/partial frame connection to terminate at read deadline")
	}

	// Verify the single semaphore permit was released cleanly after the read-deadline exit.
	recoverDeadline := time.Now().Add(time.Second)
	for {
		rec, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("post-timeout recovery dial: %v", err)
		}
		_ = rec.SetDeadline(time.Now().Add(time.Second))
		_, _ = rec.Write([]byte(`{"action":"ping"}`))
		line, rErr := bufio.NewReader(rec).ReadString('\n')
		_ = rec.Close()
		if rErr == nil && strings.Contains(line, `"PONG"`) {
			break
		}
		if time.Now().After(recoverDeadline) {
			t.Fatalf("daemon did not release slot after read timeout: %v", rErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type recordingDeadlineConn struct {
	net.Conn
	deadlines []time.Time
}

func (r *recordingDeadlineConn) SetWriteDeadline(t time.Time) error {
	r.deadlines = append(r.deadlines, t)
	return nil
}

func (r *recordingDeadlineConn) Write(p []byte) (int, error) {
	return len(p), nil
}

func TestDaemonServer_WriteDeadlineConnRefreshes(t *testing.T) {
	rec := &recordingDeadlineConn{}
	wc := &writeDeadlineConn{Conn: rec, writeTimeout: 250 * time.Millisecond}
	if _, err := wc.Write([]byte("a")); err != nil {
		t.Fatalf("first write: %v", err)
	}
	if _, err := wc.Write([]byte("b")); err != nil {
		t.Fatalf("second write: %v", err)
	}
	if len(rec.deadlines) != 2 {
		t.Fatalf("expected 2 refreshed write deadlines, got %d", len(rec.deadlines))
	}
	if rec.deadlines[1].Before(rec.deadlines[0]) {
		t.Fatalf("expected monotonic refreshed write deadline: %v < %v", rec.deadlines[1], rec.deadlines[0])
	}
}

func waitForSocketReady(t *testing.T, sockPath string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if socketReady(sockPath) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("socket %s did not become ready in time", sockPath)
}

func assertDaemonPong(t *testing.T, sockPath string) {
	t.Helper()
	c, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial ping: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, wErr := c.Write([]byte(`{"action":"ping"}`)); wErr != nil {
		t.Fatalf("write ping: %v", wErr)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.Contains(line, `"PONG"`) {
		t.Fatalf("expected PONG response, got %q (err=%v)", line, err)
	}
}

func dialAndWrite(t *testing.T, sockPath, payload string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", sockPath, err)
	}
	if _, err := c.Write([]byte(payload)); err != nil {
		_ = c.Close()
		t.Fatalf("write payload: %v", err)
	}
	return c
}

func waitDaemonExit(t *testing.T, errCh <-chan error, label string) {
	t.Helper()
	select {
	case sErr := <-errCh:
		if sErr != nil {
			t.Fatalf("%s ListenAndServe returned unexpected error: %v", label, sErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not exit in time", label)
	}
}

func startReplacementDaemon(t *testing.T, sockPath string) func() {
	t.Helper()
	srv2 := NewDaemonServer(nil, sockPath).
		WithMaxConns(4).
		WithTimeouts(2*time.Second, 2*time.Second)
	ctx2, cancel2 := context.WithCancel(context.Background())
	err2Ch := make(chan error, 1)
	go func() {
		err2Ch <- srv2.ListenAndServe(ctx2)
	}()
	waitForSocketReady(t, sockPath)
	return func() {
		cancel2()
		_ = srv2.Close()
		select {
		case <-err2Ch:
		case <-time.After(2 * time.Second):
		}
	}
}

func TestDaemonServer_CloseDoesNotUnlinkReplacementSocket(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "lkbp-replace-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	sockPath := filepath.Join(tmpDir, "lk.sock")

	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once

	srv1 := NewDaemonServer(nil, sockPath).
		WithMaxConns(4).
		WithTimeouts(5*time.Second, 2*time.Second)
	srv1.SessionAuthorizer = func(_ *protocol.PeerCredentials, _ []string) error {
		enteredOnce.Do(func() { close(entered) })
		<-release
		return errors.New("aborted")
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	err1Ch := make(chan error, 1)
	go func() {
		err1Ch <- srv1.ListenAndServe(ctx1)
	}()
	waitForSocketReady(t, sockPath)

	// Hold both a partial-frame reader (must unblock on Close) and a gated handler (blocks wg.Wait).
	stalledConn := dialAndWrite(t, sockPath, "{")
	defer func() { _ = stalledConn.Close() }()

	authConn := dialAndWrite(t, sockPath, `{"action":"create_session","allowed_secrets":["k"]}`)
	defer func() { _ = authConn.Close() }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for srv1 handler to enter SessionAuthorizer")
	}

	// Close srv1: stalled partial-frame connection must unblock immediately, and srv2 can bind sockPath.
	if err := srv1.Close(); err != nil {
		t.Fatalf("srv1.Close: %v", err)
	}
	_ = stalledConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, rErr := bufio.NewReader(stalledConn).ReadString('\n'); rErr == nil {
		t.Fatal("expected stalled connection to unblock and close immediately on srv1.Close()")
	}

	stopSrv2 := startReplacementDaemon(t, sockPath)
	defer stopSrv2()
	assertDaemonPong(t, sockPath)

	// Unblock srv1's gated handler and wait for srv1.ListenAndServe to finish cleanup.
	close(release)
	waitDaemonExit(t, err1Ch, "srv1")

	// srv2's socket must still exist and answer PONG after srv1 finishes deferred cleanup.
	if _, statErr := os.Lstat(sockPath); statErr != nil {
		t.Fatalf("srv2 socket unlinked by srv1 cleanup: %v", statErr)
	}
	assertDaemonPong(t, sockPath)
}
