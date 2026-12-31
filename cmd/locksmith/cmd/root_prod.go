//go:build !locksmith_test_harness

package cmd

func defaultInitTestHarness(_ *App) bool {
	return false
}
