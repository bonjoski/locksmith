//go:build darwin

package locksmith

import (
	"debug/macho"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func copyCurrentExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	src, err := os.Open(exe) // #nosec G304 -- test copies current test binary to temp file
	if err != nil {
		t.Fatalf("open executable: %v", err)
	}
	defer func() { _ = src.Close() }()

	dstPath := filepath.Join(t.TempDir(), "locksmith-copy")
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		t.Fatalf("create copy: %v", err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		t.Fatalf("copy executable: %v", err)
	}
	if err := dst.Close(); err != nil {
		t.Fatalf("close copy: %v", err)
	}
	return dstPath
}

func runCodesign(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("codesign", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("codesign %v failed: %v\n%s", args, err, string(out))
	}
}

func flipTextByte(t *testing.T, binPath string) {
	t.Helper()
	mf, err := macho.Open(binPath)
	if err != nil {
		t.Fatalf("macho.Open: %v", err)
	}
	var offset int64 = -1
	for _, sec := range mf.Sections {
		if sec.Seg == "__TEXT" && sec.Name == "__text" && sec.Size > 16 {
			offset = int64(sec.Offset) + 8
			break
		}
	}
	_ = mf.Close()
	if offset < 0 {
		t.Fatal("failed to locate __TEXT,__text section offset")
	}

	f, err := os.OpenFile(binPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open rw: %v", err)
	}
	defer func() { _ = f.Close() }()

	var buf [1]byte
	if _, err := f.ReadAt(buf[:], offset); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	buf[0] ^= 0xff
	if _, err := f.WriteAt(buf[:], offset); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
}

func TestInspectExecutableSignature_AdHocWarns(t *testing.T) {
	bin := copyCurrentExecutable(t)
	runCodesign(t, "--force", "--sign", "-", bin)

	sig := InspectExecutableSignature(bin)
	if !sig.Inspected || !sig.Codesigned || !sig.ValidSignature || !sig.AdHoc {
		t.Fatalf("unexpected ad-hoc signature info: %+v", sig)
	}
	if sig.HardenedRuntime || sig.DeveloperID || sig.AppleDevelopment || sig.TeamID != "" {
		t.Fatalf("ad-hoc binary must not report runtime/developer/team metadata: %+v", sig)
	}
	chk := evaluateMacOSCodeSignature(sig)
	if chk.Status != StatusWarn || !strings.Contains(chk.Recommendation, "make sign") {
		t.Fatalf("expected WARN with make sign recommendation, got %+v", chk)
	}
}

func TestInspectExecutableSignature_AdHocWithHardenedRuntimeStillWarns(t *testing.T) {
	bin := copyCurrentExecutable(t)
	runCodesign(t, "--force", "--options", "runtime", "--sign", "-", bin)

	sig := InspectExecutableSignature(bin)
	if !sig.Inspected || !sig.Codesigned || !sig.ValidSignature || !sig.AdHoc || !sig.HardenedRuntime {
		t.Fatalf("unexpected ad-hoc+runtime signature info: %+v", sig)
	}
	if sig.DeveloperID || sig.AppleDevelopment || sig.TeamID != "" {
		t.Fatalf("ad-hoc+runtime must not report Developer ID / Team ID: %+v", sig)
	}
	if chk := evaluateMacOSCodeSignature(sig); chk.Status != StatusWarn {
		t.Fatalf("expected WARN for ad-hoc+runtime, got %+v", chk)
	}
}

func TestInspectExecutableSignature_TamperedFailsClosed(t *testing.T) {
	bin := copyCurrentExecutable(t)
	runCodesign(t, "--force", "--options", "runtime", "--sign", "-", bin)
	flipTextByte(t, bin)

	sig := InspectExecutableSignature(bin)
	if !sig.Inspected || !sig.Codesigned || sig.ValidSignature {
		t.Fatalf("expected tampered binary to fail signature validity: %+v", sig)
	}
	if chk := evaluateMacOSCodeSignature(sig); chk.Status != StatusFail {
		t.Fatalf("expected FAIL for tampered signature, got %+v", chk)
	}
}

func TestInspectExecutableSignature_UnsignedWarns(t *testing.T) {
	bin := copyCurrentExecutable(t)
	runCodesign(t, "--remove-signature", bin)

	sig := InspectExecutableSignature(bin)
	if !sig.Inspected || sig.Codesigned || sig.ValidSignature {
		t.Fatalf("expected unsigned binary state, got %+v", sig)
	}
	if chk := evaluateMacOSCodeSignature(sig); chk.Status != StatusWarn {
		t.Fatalf("expected WARN for unsigned binary, got %+v", chk)
	}
}

func TestInspectExecutableSignature_NonMachOAndInvalidPaths(t *testing.T) {
	txt := filepath.Join(t.TempDir(), "not-a-binary.txt")
	if err := os.WriteFile(txt, []byte("hello world\n"), 0644); err != nil {
		t.Fatalf("write text file: %v", err)
	}
	sig := InspectExecutableSignature(txt)
	if sig.Inspected {
		t.Fatalf("expected non-Mach-O file not to be inspected, got %+v", sig)
	}
	if chk := evaluateMacOSCodeSignature(sig); chk.Status != StatusSkipped {
		t.Fatalf("expected SKIPPED for non-Mach-O file, got %+v", chk)
	}

	for _, bad := range []string{t.TempDir(), filepath.Join(t.TempDir(), "missing"), "/tmp/bad\x00path"} {
		if badSig := InspectExecutableSignature(bad); badSig.Inspected {
			t.Fatalf("expected %q not to be inspected, got %+v", bad, badSig)
		}
	}
}

func findDoctorCheck(t *testing.T, rep *DoctorReport, id string) DoctorCheck {
	t.Helper()
	for _, c := range rep.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("missing %s check in report: %+v", id, rep.Checks)
	return DoctorCheck{}
}

func assertInstalledDeveloperIDSignature(t *testing.T, sig BinarySignatureInfo) {
	t.Helper()
	if !sig.Inspected || !sig.Codesigned || !sig.ValidSignature || sig.AdHoc {
		t.Fatalf("unexpected Developer ID signature validity flags: %+v", sig)
	}
	if !sig.DeveloperID || !sig.HardenedRuntime || sig.TeamID != "4ZRGX438QN" {
		t.Fatalf("unexpected Developer ID identity/runtime metadata: %+v", sig)
	}
}

func TestInspectExecutableSignature_InstalledHomebrewDeveloperID(t *testing.T) {
	const brewBin = "/opt/homebrew/bin/locksmith"
	if _, err := os.Stat(brewBin); err != nil {
		t.Skip("installed Homebrew locksmith binary not present")
	}
	assertInstalledDeveloperIDSignature(t, InspectExecutableSignature(brewBin))

	rep, err := RunDoctor(DoctorOptions{
		HomeDir:        t.TempDir(),
		NonInteractive: false,
		ExecutablePath: brewBin,
	})
	if err != nil {
		t.Fatalf("RunDoctor failed: %v", err)
	}
	if rep.Verdict != "VERIFIED" || rep.Warnings != 0 || rep.Failures != 0 {
		t.Fatalf("expected VERIFIED doctor verdict for %s, got verdict=%s warnings=%d failures=%d", brewBin, rep.Verdict, rep.Warnings, rep.Failures)
	}
	chk := findDoctorCheck(t, rep, "macos-code-signature")
	if chk.Status != StatusPass || !strings.Contains(chk.Details, "4ZRGX438QN") || !strings.Contains(chk.Details, "Hardened Runtime") {
		t.Fatalf("unexpected macos-code-signature check: %+v", chk)
	}
}
