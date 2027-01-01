package cmd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/bonjoski/kit/logging"
	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestLocksmithMCP_StdoutPurityWithActiveLogging(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	// Capture os.Stdout to verify logging.NewStdioMCPLogger never writes to stdout.
	origStdout := os.Stdout
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = wOut
	t.Cleanup(func() { os.Stdout = origStdout })

	slog.SetDefault(logging.NewStdioMCPLogger(slog.LevelDebug))

	lsTest := &locksmith.Locksmith{}
	server, lm := newMCPServerWithOptions(lsTest, MCPServerOptions{})
	defer func() { _ = lm.Close() }()

	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Run(ctx, serverTransport)
	}()

	wantHidden := "sk-" + "test-" + "locksmith99"
	slog.Debug("mcp debug trace", "authorization", "Bearer "+wantHidden)
	slog.Error("mcp error trace", "dsn", "postgres"+"://user:"+"pw@127.0.0.1/db")

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	if _, err := session.ListTools(ctx, nil); err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	_ = session.Close()
	cancel()
	<-serverErr

	_ = wOut.Close()
	var captured bytes.Buffer
	_, _ = io.Copy(&captured, rOut)
	_ = rOut.Close()

	if captured.Len() != 0 {
		t.Fatalf("expected zero non-JSON-RPC bytes on os.Stdout, got %q", captured.String())
	}
}

func TestDaemonAgentMCPLogFlagsValidation(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	if fmtVal, lvlVal, err := parseDaemonLogConfig("TEXT", "Warn"); err != nil || fmtVal != "text" || lvlVal != slog.LevelWarn {
		t.Fatalf("parseDaemonLogConfig valid failed: fmt=%q lvl=%v err=%v", fmtVal, lvlVal, err)
	}
	if _, _, err := parseDaemonLogConfig("yaml", "info"); err == nil {
		t.Fatal("expected error for invalid --log-format=yaml")
	}
	if _, _, err := parseDaemonLogConfig("json", "trace"); err == nil {
		t.Fatal("expected error for invalid --log-level=trace")
	}

	if err := configureStdioMCPLogger("json", "debug"); err != nil {
		t.Fatalf("configureStdioMCPLogger json failed: %v", err)
	}
	if err := configureStdioMCPLogger("text", "warn"); err != nil {
		t.Fatalf("configureStdioMCPLogger text failed: %v", err)
	}
	if err := configureStdioMCPLogger("yaml", "info"); err == nil {
		t.Fatal("expected error for invalid --log-format=yaml on stdio MCP server")
	}

	// Verify Cobra commands reject invalid flags fail-closed.
	app := &App{}
	dCmd := newDaemonCmd(app)
	dCmd.SetArgs([]string{"status", "--log-format=yaml"})
	if err := dCmd.Execute(); err == nil || !strings.Contains(err.Error(), "invalid --log-format") {
		t.Fatalf("daemon command should fail closed on invalid --log-format, got: %v", err)
	}

	aCmd := newAgentCmd(app)
	aCmd.SetArgs([]string{"status", "--log-level=trace"})
	if err := aCmd.Execute(); err == nil || !strings.Contains(err.Error(), "invalid --log-level") {
		t.Fatalf("agent command should fail closed on invalid --log-level, got: %v", err)
	}

	mCmd := newMCPCmd(app)
	mCmd.SetArgs([]string{"--log-format=yaml"})
	if err := mCmd.Execute(); err == nil || !strings.Contains(err.Error(), "invalid --log-format") {
		t.Fatalf("mcp command should fail closed on invalid --log-format, got: %v", err)
	}
}

func TestDaemonAndAgentInvokeRootPersistentPreRunE(t *testing.T) {
	prevLogger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	// Set an invalid EPVP policy env var so root app.persistentPreRunE fails closed
	// before reaching RunE — proving daemon and agent PersistentPreRunE still traverse root.
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", "{invalid-json")

	for _, args := range [][]string{
		{"daemon", "start", "--log-format=json", "--log-level=info"},
		{"agent", "add", "mykey", "/nonexistent", "--log-format=text", "--log-level=warn"},
	} {
		root := NewRootCmd(&App{})
		root.SetArgs(args)
		err := root.Execute()
		if err == nil {
			t.Fatalf("root.Execute(%v) succeeded despite invalid EPVP policy, expected root persistentPreRunE error", args)
		}
		if !strings.Contains(err.Error(), "LOCKSMITH_INVALID_POLICY") && !strings.Contains(err.Error(), "BONJOSKI_POLICY_LOCKSMITH") {
			t.Fatalf("root.Execute(%v) failed with %v, expected EPVP policy error from root persistentPreRunE", args, err)
		}
	}
}
