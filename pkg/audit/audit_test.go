package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestAuditEventNormalization(t *testing.T) {
	ev := Event{
		SecretName: "test/secret",
	}.Normalize()

	if ev.ID == "" {
		t.Errorf("expected auto-generated ID, got empty")
	}
	if ev.TimestampMS <= 0 {
		t.Errorf("expected positive TimestampMS, got %d", ev.TimestampMS)
	}
	if ev.ClientPID <= 0 {
		t.Errorf("expected positive ClientPID, got %d", ev.ClientPID)
	}
	if ev.BinaryPath == "" {
		t.Errorf("expected non-empty BinaryPath")
	}
	if ev.BinaryHash == "" {
		t.Errorf("expected non-empty BinaryHash")
	}
	if ev.Identity == "" {
		t.Errorf("expected non-empty Identity")
	}
	if ev.Outcome != OutcomeGranted {
		t.Errorf("expected default OutcomeGranted, got %s", ev.Outcome)
	}
}

func readEventsFromDisk(t *testing.T, path string) []Event {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("failed to open audit file: %v", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	var readEvents []Event
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var parsed Event
		if err := json.Unmarshal(line, &parsed); err != nil {
			t.Fatalf("failed to unmarshal JSON line: %v", err)
		}
		readEvents = append(readEvents, parsed)
	}
	return readEvents
}

func TestWriteAndReadAuditEvents(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "audit.jsonl")

	events := []Event{
		{
			SecretName: "git/github.com/bonjoski",
			Identity:   "git-credential",
			Outcome:    OutcomeGranted,
			Reason:     "Git credential query",
		},
		{
			SecretName: "gpg/passphrase",
			Identity:   "gpg:pinentry",
			Outcome:    OutcomeGranted,
			Reason:     "GPG signing passphrase request",
		},
		{
			SecretName: "unauthorized/key",
			Identity:   "cli:locksmith",
			Outcome:    OutcomeDenied,
			Reason:     "Denied by policy",
		},
		{
			SecretName: "ephemeral/lease-1",
			Identity:   "spiffe://aegisbox.internal/agent/sandbox",
			Outcome:    OutcomeRevoked,
			Reason:     "Lease TTL expired",
		},
	}

	for _, ev := range events {
		if err := WriteEvent(logPath, ev); err != nil {
			t.Fatalf("WriteEvent failed: %v", err)
		}
	}

	readEvents := readEventsFromDisk(t, logPath)
	if len(readEvents) != 4 {
		t.Fatalf("expected 4 events, got %d", len(readEvents))
	}

	if readEvents[0].SecretName != "git/github.com/bonjoski" || readEvents[0].Outcome != OutcomeGranted {
		t.Errorf("unexpected event 0: %+v", readEvents[0])
	}
	if readEvents[1].SecretName != "gpg/passphrase" || readEvents[1].Identity != "gpg:pinentry" {
		t.Errorf("unexpected event 1: %+v", readEvents[1])
	}
	if readEvents[2].Outcome != OutcomeDenied || readEvents[2].Reason != "Denied by policy" {
		t.Errorf("unexpected event 2: %+v", readEvents[2])
	}
	if readEvents[3].Outcome != OutcomeRevoked || readEvents[3].Reason != "Lease TTL expired" {
		t.Errorf("unexpected event 3: %+v", readEvents[3])
	}
}

func TestConcurrentAuditWriting(t *testing.T) {
	tmpDir := t.TempDir()
	logPath := filepath.Join(tmpDir, "concurrent_audit.jsonl")

	var wg sync.WaitGroup
	workers := 10
	eventsPerWorker := 20

	for i := 0; i < workers; i++ {
		wg.Add(1)
		workerID := i
		go func() {
			defer wg.Done()
			for j := 0; j < eventsPerWorker; j++ {
				ev := Event{
					SecretName: "test/secret",
					Identity:   "worker",
					Outcome:    OutcomeGranted,
					ClientPID:  1000 + workerID,
				}
				if err := WriteEvent(logPath, ev); err != nil {
					t.Errorf("worker %d write failed: %v", workerID, err)
				}
			}
		}()
	}

	wg.Wait()

	// Read and verify all 200 events are valid uncorrupted JSON lines
	file, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("failed to open audit file: %v", err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	count := 0
	for scanner.Scan() {
		line := scanner.Bytes()
		var parsed Event
		if err := json.Unmarshal(line, &parsed); err != nil {
			t.Fatalf("corrupted JSON encountered at line %d: %v", count+1, err)
		}
		count++
	}

	expected := workers * eventsPerWorker
	if count != expected {
		t.Fatalf("expected %d lines, got %d", expected, count)
	}
}

func TestWriteEventRejectsSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "target.jsonl")
	if err := os.WriteFile(target, []byte("original\n"), 0o600); err != nil {
		t.Fatalf("failed to write target file: %v", err)
	}
	linkPath := filepath.Join(tmpDir, "audit_link.jsonl")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}

	err := WriteEvent(linkPath, Event{SecretName: "test/secret", Outcome: OutcomeGranted})
	if err == nil {
		t.Fatalf("expected WriteEvent to reject symlink %q, got nil", linkPath)
	}

	data, readErr := os.ReadFile(target)
	if readErr != nil {
		t.Fatalf("failed to read target file: %v", readErr)
	}
	if string(data) != "original\n" {
		t.Fatalf("target file was modified through symlink: %q", string(data))
	}
}

func TestWriteEventRejectsEmptyPath(t *testing.T) {
	for _, p := range []string{"", "   "} {
		if err := WriteEvent(p, Event{SecretName: "test/secret"}); err == nil {
			t.Fatalf("expected WriteEvent(%q) to return an error", p)
		}
	}
}

func TestDefaultAuditPathFailClosedWithoutHome(t *testing.T) {
	t.Setenv("LOCKSMITH_AUDIT_PATH", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	if got := DefaultAuditPath(); got != "" {
		t.Fatalf("expected empty DefaultAuditPath when HOME and LOCKSMITH_AUDIT_PATH are unset, got %q", got)
	}
}

func TestHashFileRejectsNonRegular(t *testing.T) {
	if _, err := HashFile(t.TempDir()); err == nil {
		t.Fatal("expected HashFile to reject directory")
	}
	if _, err := HashFile("   "); err == nil {
		t.Fatal("expected HashFile to reject blank path")
	}
}

func TestAdversarial_AuditConfinesParentDirAndHashFile(t *testing.T) {
	tmpDir := t.TempDir()
	realDir := filepath.Join(tmpDir, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	victim := filepath.Join(realDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched\n"), 0o600); err != nil {
		t.Fatalf("write victim: %v", err)
	}

	symDir := filepath.Join(tmpDir, "symdir")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}

	// WriteEvent must refuse traversing a symlinked ancestor directory.
	if err := WriteEvent(filepath.Join(symDir, "nested", "audit.jsonl"), Event{SecretName: "s", Outcome: OutcomeGranted}); err == nil {
		t.Fatal("FAIL-OPEN: WriteEvent traversed symlinked ancestor directory")
	}
	if _, err := os.Lstat(filepath.Join(realDir, "nested")); !os.IsNotExist(err) {
		t.Fatal("FAIL-OPEN: WriteEvent created subdirectory inside symlink target")
	}

	// HashFile must refuse symlinked file and symlinked ancestor directory.
	symFile := filepath.Join(realDir, "link.txt")
	if err := os.Symlink(victim, symFile); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if _, err := HashFile(symFile); err == nil {
		t.Fatal("FAIL-OPEN: audit.HashFile followed symlinked file")
	}
	if _, err := HashFile(filepath.Join(symDir, "victim.txt")); err == nil {
		t.Fatal("FAIL-OPEN: audit.HashFile traversed symlinked ancestor directory")
	}
}
