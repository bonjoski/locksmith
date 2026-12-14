package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/migrate"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
)

func execRootJSON[T any](t *testing.T, args []string) (T, string, string) {
	t.Helper()
	outBuf, errBuf := setupTest()
	rootCmd.SetArgs(args)
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("command %v failed: %v (stderr=%s)", args, err, errBuf.String())
	}
	var out T
	if err := json.Unmarshal(outBuf.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal %v JSON: %v (raw=%s)", args, err, outBuf.String())
	}
	return out, outBuf.String(), errBuf.String()
}

func assertNoSecretLeak(t *testing.T, label, combined string, canaries ...string) {
	t.Helper()
	for _, c := range canaries {
		if strings.Contains(combined, c) {
			t.Fatalf("STRIDE VIOLATION: canary secret leaked into %s:\n%s", label, combined)
		}
	}
}

func verifyMigrateDryRunHuman(t *testing.T, ws, canary string) {
	t.Helper()
	outBuf, errBuf := setupTest()
	rootCmd.SetArgs([]string{"migrate", ".env", "--dir", ws, "--project", "dry-app", "--dry-run"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("migrate --dry-run failed: %v (stderr=%s)", err, errBuf.String())
	}
	assertNoSecretLeak(t, "migrate --dry-run", outBuf.String()+errBuf.String(), canary, "super-secret-db-canary-42")
	if !strings.Contains(outBuf.String(), "OPENAI_API_KEY") || !strings.Contains(outBuf.String(), "project/dry-app/OPENAI_API_KEY") {
		t.Fatalf("expected planned key and target path in dry-run output, got:\n%s", outBuf.String())
	}
}

func verifyMigrateDryRunJSON(t *testing.T, ws, canary string) {
	t.Helper()
	res, rawOut, rawErr := execRootJSON[migrate.Result](t, []string{"migrate", ".env", "--dir", ws, "--project", "dry-app", "--dry-run", "--json"})
	assertNoSecretLeak(t, "migrate --dry-run --json", rawOut+rawErr, canary)
	if !res.DryRun || res.Status != "dry_run" || res.ImportedCount != 0 || res.Shredded || res.GitignoreUpdated {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	if len(res.PlannedEntries) != 2 || res.PlannedEntries[0].ValueBytes != len(canary) || len(res.PlannedGitignoreAdd) != 3 {
		t.Fatalf("unexpected planned entries/gitignore: %+v", res)
	}
}

// TestAdversarial_MigrateDryRunCanaryNonDisclosure verifies RFC-2026-11-30-75 STRIDE Information Disclosure:
// `locksmith migrate --dry-run [--json]` must NEVER print or serialize raw secret values,
// must report key names + byte lengths + planned .gitignore diff, and must leave disk & vault untouched.
func TestAdversarial_MigrateDryRunCanaryNonDisclosure(t *testing.T) {
	canary := "sk-" + "live-" + "CANARY-DRYRUN-NEVER-LEAK-98765"
	ws := t.TempDir()
	envFile := filepath.Join(ws, ".env")
	envContent := "OPENAI_API_KEY=" + canary + "\nDB_PASS=super-secret-db-canary-42\n"
	if err := os.WriteFile(envFile, []byte(envContent), 0600); err != nil {
		t.Fatal(err)
	}

	verifyMigrateDryRunHuman(t, ws, canary)
	verifyMigrateDryRunJSON(t, ws, canary)

	gotEnv, err := os.ReadFile(envFile)
	if err != nil || string(gotEnv) != envContent {
		t.Fatalf("dry-run mutated .env! err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(ws, ".gitignore")); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not create or mutate .gitignore")
	}
}

// TestAdversarial_MigrateDryRunRejectsSymlink ensures --dry-run retains os.OpenRoot + Lstat symlink refusal.
func TestAdversarial_MigrateDryRunRejectsSymlink(t *testing.T) {
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.key")
	if err := os.WriteFile(victim, []byte("PRIVATE=secret-victim-value\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ws := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(ws, ".env")); err != nil {
		t.Fatal(err)
	}

	outBuf, errBuf := setupTest()
	rootCmd.SetArgs([]string{"migrate", ".env", "--dir", ws, "--dry-run", "--json"})
	err := rootCmd.Execute()
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.Code != "LOCKSMITH_SYMLINK_REJECTED" {
		t.Fatalf("expected LOCKSMITH_SYMLINK_REJECTED in dry-run, got %T %v (out=%s err=%s)", err, err, outBuf.String(), errBuf.String())
	}
	assertNoSecretLeak(t, "symlink dry-run", outBuf.String()+errBuf.String(), "secret-victim-value")
}

type failingVerifyStore struct {
	stored map[string]string
}

func (f *failingVerifyStore) RequiresInteractiveUnlock() bool { return false }
func (f *failingVerifyStore) BeginBatch(_ context.Context) error {
	return nil
}
func (f *failingVerifyStore) StoreSecret(_ context.Context, key string, val []byte, _ time.Time, _ map[string]string) error {
	if f.stored == nil {
		f.stored = make(map[string]string)
	}
	f.stored[key] = string(val)
	return nil
}
func (f *failingVerifyStore) Exists(_ context.Context, _ string) (bool, error) {
	return false, nil
}

// TestAdversarial_MigrateReadBackVerificationAbortsShred verifies that if store.Exists fails,
// migrate aborts fail-closed and NEVER shreds the source .env file.
func TestAdversarial_MigrateReadBackVerificationAbortsShred(t *testing.T) {
	ws := t.TempDir()
	envPath := filepath.Join(ws, ".env")
	if err := os.WriteFile(envPath, []byte("TOKEN=must-not-be-lost\n"), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := migrate.MigrateEnv(context.Background(), migrate.Options{
		WorkspaceRoot: ws,
		EnvFile:       ".env",
		ProjectName:   "verify-app",
		Store:         &failingVerifyStore{},
	})
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.Code != "LOCKSMITH_VERIFY_FAILED" {
		t.Fatalf("expected LOCKSMITH_VERIFY_FAILED, got %T %v", err, err)
	}
	if _, statErr := os.Stat(envPath); statErr != nil {
		t.Fatalf("DATA LOSS: source .env was deleted despite read-back verification failure: %v", statErr)
	}
}

func startTestLeaseDaemon(t *testing.T, canary string) (string, <-chan error, context.CancelFunc) {
	t.Helper()
	sockDir, err := os.MkdirTemp("/tmp", "ls-adv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "locksmithd.sock")

	mc := &mockCache{secrets: map[string]locksmith.Secret{
		"demo/api_key": {
			Value:     []byte(canary),
			CreatedAt: time.Now(),
			ExpiresAt: time.Now().Add(time.Hour),
		},
	}}
	vault := locksmith.NewWithCache(mc)
	vault.Backend = &mockBackend{cache: mc}
	vault.Options.DisableAudit = true

	lm := locksmith.NewLeaseManager(vault, locksmith.LeaseManagerOptions{
		DefaultTTL:    5 * time.Minute,
		MaxTTL:        1 * time.Hour,
		WatchInterval: 200 * time.Millisecond,
	})
	if _, err := lm.CreateSession(os.Getpid(), 5*time.Minute, []string{"*"}); err != nil {
		t.Fatalf("create session: %v", err)
	}

	srv := locksmith.NewDaemonServer(lm, sockPath)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(sockPath); err == nil && locksmith.ProbeLeaseStatus(sockPath).DaemonReachable {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	return sockPath, done, cancel
}

func verifyStepUpActiveStatus(t *testing.T, sockPath, canary string) {
	t.Helper()
	st, rawOut, rawErr := execRootJSON[locksmith.LeaseStatus](t, []string{"step-up", "--status", "--json", "--socket", sockPath})
	assertNoSecretLeak(t, "step-up --status", rawOut+rawErr, canary)
	if !st.DaemonReachable || !st.ActiveLease || st.RemainingSec <= 0 || st.BurstRemaining <= 0 {
		t.Fatalf("unexpected active LeaseStatus: %+v", st)
	}
}

func verifyDaemonHealthAndLiveGC(t *testing.T, sockPath string) {
	t.Helper()
	health, _, _ := execRootJSON[locksmith.DaemonHealthResult](t, []string{"daemon", "health", "--json", "--socket", sockPath})
	if !health.Healthy || !health.DaemonReachable || health.PID <= 0 {
		t.Fatalf("unexpected health response: %+v", health)
	}
	gcLive, _, _ := execRootJSON[locksmith.DaemonGCResult](t, []string{"daemon", "gc", "--json", "--socket", sockPath})
	if gcLive.Removed || !gcLive.Skipped {
		t.Fatalf("expected daemon gc to skip live socket, got: %+v", gcLive)
	}
}

func verifyStepUpRevokeAndDaemonStop(t *testing.T, sockPath string, done <-chan error) {
	t.Helper()
	_, errBuf := setupTest()
	rootCmd.SetArgs([]string{"step-up", "--revoke", "--json", "--socket", sockPath})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("step-up --revoke failed: %v (stderr=%s)", err, errBuf.String())
	}
	if afterRevoke := locksmith.ProbeLeaseStatus(sockPath); afterRevoke.ActiveLease || afterRevoke.RemainingSec != 0 {
		t.Fatalf("expected active lease cleared after --revoke, got: %+v", afterRevoke)
	}

	_, errBuf = setupTest()
	rootCmd.SetArgs([]string{"daemon", "stop", "--json", "--socket", sockPath})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("daemon stop failed: %v (stderr=%s)", err, errBuf.String())
	}
	select {
	case srvErr := <-done:
		if srvErr != nil {
			t.Fatalf("daemon server exited with error: %v", srvErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not shut down within 2s after daemon stop")
	}
}

// TestAdversarial_StepUpStatusAndDaemonLifecycle verifies read-only lease TTL probes,
// canary secret non-disclosure, lease revocation, daemon health, and authenticated shutdown.
func TestAdversarial_StepUpStatusAndDaemonLifecycle(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket test")
	}

	canary := "CANARY-LEASE-SECRET-NEVER-EXPOSED-777"
	sockPath, done, cancel := startTestLeaseDaemon(t, canary)
	defer cancel()

	verifyStepUpActiveStatus(t, sockPath, canary)
	verifyDaemonHealthAndLiveGC(t, sockPath)
	verifyStepUpRevokeAndDaemonStop(t, sockPath, done)
}

func assertGCErrorCode(t *testing.T, sockPath, wantCode string) {
	t.Helper()
	_, err := locksmith.GCDaemonSocket(sockPath)
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.Code != wantCode {
		t.Fatalf("expected %s, got %T %v", wantCode, err, err)
	}
}

func createStaleSocket(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	_ = os.Chmod(path, mode)
	_ = l.Close()
}

// TestAdversarial_DaemonGCRefusesSymlinkNonSocketPermissiveAndCleansStale enforces STRIDE Tampering / Symlink Attack.
func TestAdversarial_DaemonGCRefusesSymlinkNonSocketPermissiveAndCleansStale(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket test")
	}

	sockDir, err := os.MkdirTemp("/tmp", "ls-gc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	victim := filepath.Join(sockDir, "victim.txt")
	_ = os.WriteFile(victim, []byte("precious"), 0600)
	symSock := filepath.Join(sockDir, "sym.sock")
	if err := os.Symlink(victim, symSock); err != nil {
		t.Fatal(err)
	}

	assertGCErrorCode(t, symSock, "LOCKSMITH_GC_SYMLINK_REFUSED")
	if _, statErr := os.Stat(victim); statErr != nil {
		t.Fatalf("victim file was removed during symlink GC refusal!")
	}
	assertGCErrorCode(t, victim, "LOCKSMITH_GC_NOT_SOCKET")

	permSock := filepath.Join(sockDir, "perm.sock")
	createStaleSocket(t, permSock, 0666)
	assertGCErrorCode(t, permSock, "LOCKSMITH_GC_INSECURE_PERMS")

	staleSock := filepath.Join(sockDir, "locksmithd.sock")
	createStaleSocket(t, staleSock, 0600)
	gcRes, err := locksmith.GCDaemonSocket(staleSock)
	if err != nil || !gcRes.Removed {
		t.Fatalf("expected stale 0600 socket GC to succeed, got res=%+v err=%v", gcRes, err)
	}
	if _, statErr := os.Lstat(staleSock); !os.IsNotExist(statErr) {
		t.Fatalf("expected stale socket to be unlinked")
	}
}

// TestAdversarial_HeadlessNonInteractiveN8LatencyAndSkippedTruth enforces:
// - <250ms wall clock across N=8 concurrent goroutines with stdin=nil and 0 Touch ID triggers
// - Synthetic clean HOME emits SKIPPED (never false-green PASS) for unprobed enclave/entitlement/socket checks.
func TestAdversarial_HeadlessNonInteractiveN8LatencyAndSkippedTruth(t *testing.T) {
	const workers = 8
	cleanHome := t.TempDir()
	missingSock := filepath.Join(cleanHome, ".locksmith", "locksmithd.sock")

	start := time.Now()
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := locksmith.RunDoctor(locksmith.DoctorOptions{
				HomeDir:        cleanHome,
				NonInteractive: true,
			})
			if err != nil {
				errCh <- err
				return
			}
			if !rep.Healthy || rep.Failures != 0 {
				errCh <- errors.New("clean home doctor unexpectedly failed")
				return
			}
			_ = locksmith.ProbeLeaseStatus(missingSock)
		}()
	}
	wg.Wait()
	close(errCh)
	elapsed := time.Since(start)

	for err := range errCh {
		t.Fatalf("concurrent headless probe failed: %v", err)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("STRIDE DoS/Latency SLA violated: N=%d headless doctor+step-up took %v (max 250ms)", workers, elapsed)
	}

	rep, err := locksmith.RunDoctor(locksmith.DoctorOptions{
		HomeDir:        cleanHome,
		NonInteractive: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	statusByID := make(map[string]locksmith.CheckStatus, len(rep.Checks))
	for _, c := range rep.Checks {
		statusByID[c.ID] = c.Status
	}
	for _, id := range []string{"daemon-socket-liveness", "spiffe-socket-liveness"} {
		if statusByID[id] != locksmith.StatusSkipped {
			t.Errorf("expected %s to be SKIPPED in synthetic clean HOME, got %q (must never emit false-green PASS)", id, statusByID[id])
		}
	}
	if statusByID["enclave-hardware-availability"] == locksmith.StatusPass {
		t.Errorf("expected enclave-hardware-availability not to claim false-green PASS in headless non-interactive mode, got PASS")
	}
	if rep.Skipped == 0 {
		t.Errorf("expected Skipped > 0 in synthetic clean headless HOME, got %+v", rep)
	}
}

func verifyUnknownFlagCalmFixForward(t *testing.T) {
	t.Helper()
	_, _ = setupTest()
	rootCmd.SetArgs([]string{"--definitely-not-a-flag"})
	err := rootCmd.Execute()
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.ExitCode != 2 {
		t.Fatalf("expected exit-2 FixForwardError for unknown flag, got %T %v", err, err)
	}

	var textBuf, jsonBuf bytes.Buffer
	if code := ux.RenderError(&textBuf, err, ux.RenderErrorOptions{}); code != 2 {
		t.Fatalf("expected exit code 2, got %d", code)
	}
	if lines := strings.Split(strings.TrimSuffix(textBuf.String(), "\n"), "\n"); len(lines) > 3 {
		t.Fatalf("expected <=3 calm stderr lines, got %d:\n%s", len(lines), textBuf.String())
	}

	ffe.Rendered = false
	_ = ux.RenderError(&jsonBuf, err, ux.RenderErrorOptions{AsJSON: true})
	var decoded ux.FixForwardError
	if uErr := json.Unmarshal(jsonBuf.Bytes(), &decoded); uErr != nil || decoded.ExitCode != 2 {
		t.Fatalf("expected valid JSON FixForwardError, got err=%v raw=%s", uErr, jsonBuf.String())
	}
}

func verifyGroupedCleanHelp(t *testing.T) {
	t.Helper()
	outBuf, _ := setupTest()
	rootCmd.SetArgs([]string{"--help"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	helpText := outBuf.String()
	for _, want := range []string{
		"Core Secrets:", "Execution & Injection:", "Workstation Plugins:",
		"Identity, CA & Leases:", "Agent MCP, UI & Diagnostics:",
		"[Agent-Safe: Opaque]", "[Plugin: Raw-Stdout]", "[Human-Interactive]", "FD-3",
	} {
		if !strings.Contains(helpText, want) {
			t.Errorf("expected %q in root --help output", want)
		}
	}
	if strings.Contains(helpText, "[=true|false]") {
		t.Errorf("found noisy [=true|false] boolean flag annotation in --help:\n%s", helpText)
	}
}

func verifyAliasesAndVersionJSON(t *testing.T) {
	t.Helper()
	for alias, canonical := range map[string]string{"ls": "list", "rm": "delete"} {
		found, _, findErr := rootCmd.Find([]string{alias})
		if findErr != nil || found == nil || found.Name() != canonical {
			t.Fatalf("expected alias %q to resolve to %q, got %v (err=%v)", alias, canonical, found, findErr)
		}
	}
	vInfo, _, _ := execRootJSON[locksmith.VersionInfo](t, []string{"version", "--json"})
	if vInfo.Version != locksmith.Version || vInfo.GoVersion == "" {
		t.Fatalf("unexpected version provenance: %+v", vInfo)
	}
}

// TestAdversarial_UnknownFlagCalmFixForwardAndCleanHelp enforces UB-CLI-v2 parse errors and clean grouped help.
func TestAdversarial_UnknownFlagCalmFixForwardAndCleanHelp(t *testing.T) {
	verifyUnknownFlagCalmFixForward(t)
	verifyGroupedCleanHelp(t)
	verifyAliasesAndVersionJSON(t)
}

// TestAdversarial_DoctorWorkstationV1JSONContract locks backwards compatibility with downstream
// callers that invoke `locksmith doctor --workstation --json` and
// unmarshal `"passed"` as a bool alongside `schema_version: "locksmith.workstation_doctor.v1"`,
// while default `locksmith doctor --json` emits the itemized v2 DoctorReport (`passed` as int).
func TestAdversarial_DoctorWorkstationV1JSONContract(t *testing.T) {
	cleanHome := t.TempDir()

	type v1Payload struct {
		SchemaVersion string `json:"schema_version"`
		Passed        bool   `json:"passed"`
		ChecksRun     int    `json:"checks_run"`
		ChecksPassed  int    `json:"checks_passed"`
		Findings      []any  `json:"findings"`
	}
	v1, _, _ := execRootJSON[v1Payload](t, []string{"--non-interactive", "doctor", "--workstation", "--json", "--home", cleanHome})
	if v1.SchemaVersion != locksmith.WorkstationDoctorSchemaVersion || !v1.Passed || v1.ChecksRun != 5 || v1.ChecksPassed != 5 || len(v1.Findings) != 0 {
		t.Fatalf("unexpected v1 workstation doctor payload: %+v", v1)
	}

	// Verify resetDoctorFlags clears --workstation Changed state without manual intervention
	v2, _, _ := execRootJSON[locksmith.DoctorReport](t, []string{"--non-interactive", "doctor", "--json", "--home", cleanHome})
	if v2.SchemaVersion != locksmith.DoctorSchemaVersion || !v2.Healthy || len(v2.Checks) < 9 {
		t.Fatalf("unexpected v2 doctor payload: %+v", v2)
	}

	found, _, findErr := rootCmd.Find([]string{"daemon", "start"})
	if findErr != nil || found == nil || found.Name() != "start" {
		t.Fatalf("expected 'locksmith daemon start' to resolve, got %v (err=%v)", found, findErr)
	}
}

func TestAdversarial_DoctorStrictAndTapHints(t *testing.T) {
	cleanHome := t.TempDir()
	v2, _, _ := execRootJSON[locksmith.DoctorReport](t, []string{"--non-interactive", "doctor", "--json", "--home", cleanHome})
	if v2.Verdict != "VERIFIED" {
		t.Fatalf("expected clean synthetic doctor verdict VERIFIED, got %q (warnings=%d)", v2.Verdict, v2.Warnings)
	}
	foundCodesign := false
	for _, chk := range v2.Checks {
		if chk.ID == "macos-code-signature" {
			foundCodesign = true
		}
		if strings.Contains(chk.Recommendation, "bonjoski/locksmith/locksmith") || strings.Contains(chk.Details, "keychain-access-groups") || strings.Contains(chk.Recommendation, "keychain-access-groups") {
			t.Fatalf("legacy tap or keychain-access-groups reference leaked in doctor check: %+v", chk)
		}
		if chk.ID == "daemon-socket-liveness" && !strings.Contains(chk.Recommendation, "locksmith daemon start") {
			t.Fatalf("expected 'locksmith daemon start' in daemon recommendation, got %q", chk.Recommendation)
		}
	}
	if !foundCodesign {
		t.Fatalf("expected macos-code-signature check in doctor report, got %+v", v2.Checks)
	}

	degraded := &locksmith.DoctorReport{Healthy: true, Warnings: 1, Verdict: "DEGRADED"}
	strictErr := evaluateDoctorExit(degraded, true, false)
	var ffe *ux.FixForwardError
	if !errors.As(strictErr, &ffe) || ffe.Code != "LOCKSMITH_DOCTOR_STRICT_FAILED" {
		t.Fatalf("expected LOCKSMITH_DOCTOR_STRICT_FAILED under --strict, got %T %v", strictErr, strictErr)
	}
}
