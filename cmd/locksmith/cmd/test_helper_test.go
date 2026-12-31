package cmd

import (
	"bytes"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/spf13/cobra"
)

type testEnv struct {
	app  *App
	root *cobra.Command
	out  *bytes.Buffer
	err  *bytes.Buffer
}

func newTestEnv() *testEnv {
	outBuf := new(bytes.Buffer)
	errBuf := new(bytes.Buffer)

	cfg := &locksmith.Config{
		Auth: locksmith.AuthConfig{RequireBiometrics: false},
		Notifications: locksmith.NotificationConfig{
			ExpiringThreshold: "7d",
			ShowOnGet:         false,
		},
	}

	mc := &mockCache{secrets: make(map[string]locksmith.Secret)}
	mc.secrets["nonexistent_test_key_xyz123"] = locksmith.Secret{
		Value:     []byte("test-data"),
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(time.Hour * 24),
	}

	ls := locksmith.NewWithCache(mc)
	ls.Config = cfg
	ls.Backend = &mockBackend{cache: mc}
	ls.Options.RequireBiometrics = false

	app := NewApp(locksmith.Version)
	app.Locksmith = ls
	app.Config = cfg

	root := NewRootCmd(app)
	root.SetOut(outBuf)
	root.SetErr(errBuf)
	root.SetIn(new(bytes.Buffer))

	return &testEnv{
		app:  app,
		root: root,
		out:  outBuf,
		err:  errBuf,
	}
}

// resetCmd rebuilds root against the same App/vault state with fresh flags and buffers.
func (e *testEnv) resetCmd() {
	e.app.JSONOutput = false
	e.app.Quiet = false
	e.app.NonInteractive = false
	e.app.ShowWhy = false
	e.out.Reset()
	e.err.Reset()
	e.root = NewRootCmd(e.app)
	e.root.SetOut(e.out)
	e.root.SetErr(e.err)
	e.root.SetIn(new(bytes.Buffer))
}

func (e *testEnv) setIn(s string) {
	e.root.SetIn(strings.NewReader(s))
}

func (e *testEnv) exec(args ...string) error {
	e.root.SetArgs(args)
	return e.root.Execute()
}
