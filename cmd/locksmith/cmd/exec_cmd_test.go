package cmd

import "testing"

func TestExecCommandArgs(t *testing.T) {
	env := newTestEnv()
	if err := env.exec("exec"); err == nil {
		t.Fatal("expected error when running exec without integration name")
	}
}

func TestExecCommandUnknownIntegration(t *testing.T) {
	env := newTestEnv()
	if err := env.exec("exec", "unknown-integration"); err == nil {
		t.Fatal("expected unknown integration execution to fail")
	}
}
