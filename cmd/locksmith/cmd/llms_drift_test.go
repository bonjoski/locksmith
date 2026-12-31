package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func assertRootGroupsRegistered(t *testing.T, root *cobra.Command) {
	t.Helper()
	wantGroups := map[string]bool{
		GroupCoreSecrets: false, GroupExecution: false, GroupPlugins: false,
		GroupIdentity: false, GroupDiagnostics: false,
	}
	for _, g := range root.Groups() {
		if _, ok := wantGroups[g.ID]; ok {
			wantGroups[g.ID] = true
		}
	}
	for id, found := range wantGroups {
		if !found {
			t.Errorf("expected Cobra group %q to be registered on rootCmd", id)
		}
	}
}

func assertSubcommandsInLLMsTxt(t *testing.T, root *cobra.Command, doc string) {
	t.Helper()
	checked := 0
	for _, c := range root.Commands() {
		if c.Hidden || c.Name() == "help" || c.Name() == "completion" {
			continue
		}
		checked++
		if c.GroupID == "" {
			t.Errorf("non-hidden root subcommand %q is missing a Cobra GroupID", c.Name())
		}
		if needle := "locksmith " + c.Name(); !strings.Contains(doc, needle) {
			t.Errorf("llms.txt drift: non-hidden root subcommand %q (%q) is missing from llms.txt", c.Name(), needle)
		}
	}
	if checked < 20 {
		t.Fatalf("expected >=20 user subcommands on rootCmd, found %d", checked)
	}
}

// TestLLMsTxtMatchesCobraCommands enforces zero CLI-to-doc drift between rootCmd and llms.txt:
// every non-hidden user Cobra subcommand must appear in llms.txt, belong to one of the 5 Cobra groups,
// and removed commands (spiffe server/mint, locksmith session) must stay purged.
func TestLLMsTxtMatchesCobraCommands(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "llms.txt"))
	if err != nil {
		t.Fatalf("read llms.txt: %v", err)
	}
	doc := string(raw)

	root := NewRootCmd(NewApp(""))
	assertRootGroupsRegistered(t, root)
	assertSubcommandsInLLMsTxt(t, root, doc)

	for _, mcpTool := range []string{"locksmith_checkout_lease", "locksmith_list_secrets", "locksmith_get_secret"} {
		if !strings.Contains(doc, mcpTool) {
			t.Errorf("llms.txt missing canonical UB-MCP-v1 tool %q", mcpTool)
		}
	}
	for _, stale := range []string{"spiffe server", "spiffe mint", "locksmith session"} {
		if strings.Contains(doc, stale) {
			t.Errorf("llms.txt still contains removed/ghost command %q", stale)
		}
	}
}
