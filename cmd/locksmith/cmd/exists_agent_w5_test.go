package cmd

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/ux"
)

func TestW5_ExistsFoundMissingNoLeakAndInvalidKey(t *testing.T) {
	canary := "sk-live-CANARY-NEVER-PRINT-EXISTS"
	outBuf, errBuf := setupTest()
	t.Cleanup(func() {
		jsonOutput = false
		globalQuiet = false
	})
	if err := ls.SetWithBiometrics("OPENAI_API_KEY", []byte(canary), time.Now().Add(24*time.Hour), false); err != nil {
		t.Fatalf("seed OPENAI_API_KEY: %v", err)
	}

	// 1. Found -> exit 0 JSON, zero value leak
	rootCmd.SetArgs([]string{"exists", "OPENAI_API_KEY", "--json"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("exists OPENAI_API_KEY failed: %v stderr=%s", err, errBuf.String())
	}
	var res struct {
		Key    string `json:"key"`
		Exists bool   `json:"exists"`
	}
	if err := json.Unmarshal(outBuf.Bytes(), &res); err != nil || !res.Exists || res.Key != "OPENAI_API_KEY" {
		t.Fatalf("expected Exists=true for OPENAI_API_KEY, got err=%v res=%+v out=%q", err, res, outBuf.String())
	}
	assertNoSecretLeak(t, "exists found", outBuf.String()+errBuf.String(), canary)

	// 2. Missing -> JSON on stdout + non-zero exit (1)
	outBuf, errBuf = setupTest()
	rootCmd.SetArgs([]string{"exists", "DOES_NOT_EXIST", "--json"})
	err := rootCmd.Execute()
	if err == nil {
		t.Fatalf("expected error on missing key, got nil")
	}
	var miss struct {
		Key    string `json:"key"`
		Exists bool   `json:"exists"`
	}
	if uErr := json.Unmarshal(outBuf.Bytes(), &miss); uErr != nil || miss.Exists || miss.Key != "DOES_NOT_EXIST" {
		t.Fatalf("expected exists=false JSON, got err=%v out=%q stderr=%q", uErr, outBuf.String(), errBuf.String())
	}

	// 3. Invalid whitespace key -> exit 2 FixForwardError
	outBuf, errBuf = setupTest()
	rootCmd.SetArgs([]string{"exists", "   "})
	err = rootCmd.Execute()
	var ffe *ux.FixForwardError
	if err == nil || !errorsAsFixForward(err, &ffe) || ffe.ExitCode != 2 {
		t.Fatalf("expected FixForwardError exit 2 on blank key, got %v (out=%q err=%q)", err, outBuf.String(), errBuf.String())
	}
}

func errorsAsFixForward(err error, target **ux.FixForwardError) bool {
	if ffe, ok := err.(*ux.FixForwardError); ok {
		*target = ffe
		return true
	}
	return false
}

func newW5AgentSockDir(t *testing.T) (string, string) {
	t.Helper()
	home, err := os.MkdirTemp("", "ls-w5-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sockDir := filepath.Join(home, ".locksmith")
	if err := os.MkdirAll(sockDir, 0700); err != nil {
		t.Fatal(err)
	}
	return sockDir, filepath.Join(sockDir, "ssh-agent.sock")
}

func TestW5_AgentStatusHealthEnvAndBadges(t *testing.T) {
	sockDir, sockPath := newW5AgentSockDir(t)

	outBuf, errBuf := setupTest()
	rootCmd.SetArgs([]string{"agent", "status", "--socket", sockPath, "--json"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("agent status failed: %v stderr=%s", err, errBuf.String())
	}
	var st agentSocketStatus
	if err := json.Unmarshal(outBuf.Bytes(), &st); err != nil || st.Exists || st.Reachable {
		t.Fatalf("unexpected offline agent status: %v %+v", err, st)
	}

	setupTest()
	rootCmd.SetArgs([]string{"agent", "health", "--socket", sockPath, "--json"})
	if err := rootCmd.Execute(); err == nil {
		t.Fatalf("expected agent health to fail when offline")
	}

	weirdSock := filepath.Join(sockDir, "it's agent.sock")
	outBuf, errBuf = setupTest()
	rootCmd.SetArgs([]string{"agent", "env", "--socket", weirdSock})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("agent env failed: %v stderr=%s", err, errBuf.String())
	}
	if !strings.Contains(outBuf.String(), "export SSH_AUTH_SOCK='") {
		t.Errorf("expected single-quoted SSH_AUTH_SOCK export, got %q", outBuf.String())
	}

	if !tokenCmd.Hidden {
		t.Errorf("expected tokenCmd to be Hidden=true")
	}
	if !strings.HasPrefix(awsCredsCmd.Short, "[Plugin: Raw-Stdout]") {
		t.Errorf("expected aws-creds [Plugin: Raw-Stdout] badge, got %q", awsCredsCmd.Short)
	}
	if !strings.HasPrefix(existsCmd.Short, "[Agent-Safe: Opaque]") {
		t.Errorf("expected exists [Agent-Safe: Opaque] badge, got %q", existsCmd.Short)
	}
}

func TestW5_AgentGCLiveStaleSymlinkAndPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix domain socket test")
	}
	sockDir, sockPath := newW5AgentSockDir(t)

	outside := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(outside, []byte("keep"), 0600)
	if err := os.Symlink(outside, sockPath); err == nil {
		setupTest()
		rootCmd.SetArgs([]string{"agent", "gc", "--socket", sockPath})
		if err := rootCmd.Execute(); err == nil {
			t.Errorf("expected agent gc to refuse symlink")
		}
		_ = os.Remove(sockPath)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix socket: %v", err)
	}
	if err := os.Chmod(sockPath, 0600); err != nil {
		ln.Close()
		t.Fatal(err)
	}
	outBuf, _ := setupTest()
	rootCmd.SetArgs([]string{"agent", "gc", "--socket", sockPath, "--json"})
	if err := rootCmd.Execute(); err != nil {
		ln.Close()
		t.Fatalf("live agent gc failed: %v", err)
	}
	var liveGC struct {
		Removed bool `json:"removed"`
	}
	if uErr := json.Unmarshal(outBuf.Bytes(), &liveGC); uErr != nil || liveGC.Removed {
		ln.Close()
		t.Fatalf("gc must not remove live socket: err=%v out=%s", uErr, outBuf.String())
	}
	if uln, ok := ln.(*net.UnixListener); ok {
		uln.SetUnlinkOnClose(false)
	}
	_ = ln.Close()

	outBuf, errBuf := setupTest()
	rootCmd.SetArgs([]string{"agent", "gc", "--socket", sockPath, "--json"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("stale agent gc failed: %v stderr=%s", err, errBuf.String())
	}
	var staleGC struct {
		Removed bool `json:"removed"`
	}
	if uErr := json.Unmarshal(outBuf.Bytes(), &staleGC); uErr != nil || !staleGC.Removed {
		t.Fatalf("expected gc to remove dead stale socket: err=%v out=%s", uErr, outBuf.String())
	}

	_ = os.Chmod(sockDir, 0755)
	setupTest()
	rootCmd.SetArgs([]string{"agent", "status", "--socket", sockPath})
	if err := rootCmd.Execute(); err == nil {
		t.Errorf("expected agent status to fail closed on 0755 socket dir")
	}
	_ = os.Chmod(sockDir, 0700)
}
