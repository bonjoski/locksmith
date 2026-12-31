//go:build test_native && locksmith_admin

package cmd

import (
	"testing"
)

func TestRootExecute(t *testing.T) {
	app := NewApp("test-version")
	root := NewRootCmd(app)
	root.PersistentPreRunE = nil
	root.SetArgs([]string{})
	if err := root.Execute(); err != nil {
		t.Fatalf("root.Execute failed: %v", err)
	}
}
