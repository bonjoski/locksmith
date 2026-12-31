package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/protocol"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
)

func TestPolicyCmd_SkipsVaultInitZeroBiometrics(t *testing.T) {
	pCmd := newPolicyCmd(NewApp(""))
	if !shouldSkipVaultInit(pCmd) {
		t.Fatalf("locksmith policy must skip vault init (zero Touch ID)")
	}
	for _, sub := range pCmd.Commands() {
		if !shouldSkipVaultInit(sub) {
			t.Fatalf("locksmith policy %s must skip vault init (zero Touch ID)", sub.Name())
		}
	}

	var out bytes.Buffer
	pCmd.SetOut(&out)
	pCmd.SetErr(&bytes.Buffer{})
	pCmd.SetArgs([]string{"manifest"})
	if err := pCmd.Execute(); err != nil {
		t.Fatalf("manifest failed: %v", err)
	}
	if !strings.Contains(out.String(), `"tool": "locksmith"`) {
		t.Fatalf("unexpected manifest output: %s", out.String())
	}

	out.Reset()
	pCmd.SetIn(strings.NewReader(`{"protocol_version":"1.0","tool":"locksmith","policy":{"biometric_required":true,"max_lease_duration_minutes":15}}`))
	pCmd.SetArgs([]string{"validate", "--stdin"})
	if err := pCmd.Execute(); err != nil {
		t.Fatalf("validate failed: %v", err)
	}
	var resp epvp.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || !resp.Valid {
		t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
	}
}

func TestCLI_StartupPolicyFailClosedRedactedAndExemptions(t *testing.T) {
	t.Run("malformed BONJOSKI_POLICY_LOCKSMITH fails closed with redacted UB-CLI-v2 JSON", testStartupMalformedPolicyRedacted)
	t.Run("oversized policy fails closed", testStartupOversizedPolicyFailsClosed)
	t.Run("exempt introspection commands stay usable under invalid policy", testStartupExemptCommands)
	t.Run("flag smuggling does not bypass preflight", testStartupFlagSmugglingRejected)
}

func testStartupMalformedPolicyRedacted(t *testing.T) {
	const rawSentinel = "SECRET_UNTRUSTED_LOCKSMITH_VALUE_9911!"
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", `{"biometric_required":true,"max_lease_duration_minutes":15,"`+rawSentinel+`":"`+rawSentinel+`"}`)
	err := startupPolicyPreflight([]string{"get", "MY_KEY", "--json"})
	if err == nil {
		t.Fatalf("expected fail-closed policy error")
	}
	var buf bytes.Buffer
	code := ux.RenderError(&buf, err, ux.RenderErrorOptions{AsJSON: true})
	if code != ux.ExitPolicyDeny {
		t.Fatalf("expected exit %d, got %d (stderr=%q)", ux.ExitPolicyDeny, code, buf.String())
	}
	if strings.Contains(buf.String(), rawSentinel) {
		t.Fatalf("RAW_LEAK: raw policy value echoed to output: %q", buf.String())
	}
	var ff ux.FixForwardError
	if uErr := json.Unmarshal(buf.Bytes(), &ff); uErr != nil || ff.Code != "LOCKSMITH_POLICY_INVALID" || ff.EnvVar != "BONJOSKI_POLICY_LOCKSMITH" || ff.Field != "$" || ff.RemediationCmd == "" {
		t.Fatalf("expected redacted UB-CLI-v2 FixForwardError with Field='$', got err=%v ff=%+v raw=%q", uErr, ff, buf.String())
	}
}

func testStartupOversizedPolicyFailsClosed(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", `{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["`+strings.Repeat("A", epvp.MaxEnvPolicyBytes+32)+`"]}`)
	err := startupPolicyPreflight([]string{"list"})
	if err == nil {
		t.Fatalf("expected oversized policy failure")
	}
	if strings.Contains(err.Error(), strings.Repeat("A", 16)) {
		t.Fatalf("RAW_LEAK: oversized policy echoed")
	}
}

func testStartupExemptCommands(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", `{not-valid-json`)
	for _, args := range [][]string{
		{"--help"},
		{"version"},
		{"doctor", "--json"},
		{"policy", "manifest"},
		{"policy", "validate", "--stdin"},
		{"get", "--help"},
	} {
		if !isPolicyExemptCommand(args) {
			t.Fatalf("expected %v to be exempt", args)
		}
		if err := startupPolicyPreflight(args); err != nil {
			t.Fatalf("exempt command %v failed: %v", args, err)
		}
	}
}

func testStartupFlagSmugglingRejected(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", `{not-valid-json`)
	for _, args := range [][]string{
		{"get", "MY_KEY", "--help"},
		{"--json", "get", "MY_KEY"},
		{"get", "doctor"},
		{"credential", "get"},
		{"slice", "version", "--", "/bin/echo", "hi"},
	} {
		if isPolicyExemptCommand(args) {
			t.Fatalf("expected %v NOT to be exempt", args)
		}
		if err := startupPolicyPreflight(args); err == nil {
			t.Fatalf("non-exempt command %v must fail closed", args)
		}
	}
}

func TestCLI_BehavioralPolicyEnforcement(t *testing.T) {
	t.Run("disallowed_secret_prefixes blocks get before vault init", testBehavioralGetDisallowedPrefix)
	t.Run("MCP handlers enforce allowed_mcp_tools and disallowed_secret_prefixes", testBehavioralMCPPolicy)
	t.Run("run --slice syntax and nested integrations doctor are not bypassed", testBehavioralRunSliceAndCA)
	t.Run("central SecretNameChecker chokepoints block disallowed keys", testBehavioralSecretNameChecker)
}

func testBehavioralGetDisallowedPrefix(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", `{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["ROOT_","PROD_MASTER_"]}`)
	app := NewApp("")
	root := NewRootCmd(app)
	getCmd, _, _ := root.Find([]string{"get"})
	err := root.PersistentPreRunE(getCmd, []string{"ROOT_DB_PASSWORD"})
	if err == nil {
		t.Fatalf("expected disallowed prefix rejection")
	}
	var ffe *ux.FixForwardError
	if !errors.As(err, &ffe) || ffe.ExitCode != ux.ExitPolicyDeny || ffe.Code != "LOCKSMITH_POLICY_SECRET_BLOCKED" {
		t.Fatalf("expected exit 10 FixForwardError, got %v", err)
	}
}

func testBehavioralMCPPolicy(t *testing.T) {
	pol := &epvp.Policy{
		BiometricRequired:        true,
		MaxLeaseDurationMinutes:  2,
		MCPEnabled:               true,
		AllowedMCPTools:          []string{"list_secrets"},
		DisallowedSecretPrefixes: []string{"ROOT_"},
	}
	_, errRes := handleCheckoutLeaseWithPolicy(nil, "", CheckoutLeaseInput{SecretName: "SAFE_KEY"}, pol)
	if errRes == nil || !errRes.IsError || !strings.Contains(errRes.StructuredContent.(*ux.UBMCPError).Code, "LOCKSMITH_POLICY_TOOL_BLOCKED") {
		t.Fatalf("expected LOCKSMITH_POLICY_TOOL_BLOCKED, got %+v", errRes)
	}

	pol.AllowedMCPTools = []string{"checkout_lease"}
	_, errRes = handleCheckoutLeaseWithPolicy(nil, "", CheckoutLeaseInput{SecretName: "ROOT_SECRET"}, pol)
	if errRes == nil || !errRes.IsError || !strings.Contains(errRes.StructuredContent.(*ux.UBMCPError).Code, "LOCKSMITH_POLICY_SECRET_BLOCKED") {
		t.Fatalf("expected LOCKSMITH_POLICY_SECRET_BLOCKED, got %+v", errRes)
	}

	lm := locksmith.NewLeaseManager(nil, locksmith.LeaseManagerOptions{})
	defer lm.Close()
	pol.AllowedSPIFFEIDPatterns = []string{"spiffe://bonjo.dev/workload/*"}
	_, errRes = handleCheckoutLeaseWithPolicy(lm, "", CheckoutLeaseInput{SecretName: "SAFE_KEY", SpiffeID: "spiffe://evil.example/workload/a"}, pol)
	if errRes == nil || !errRes.IsError || errRes.StructuredContent.(*ux.UBMCPError).Code != "LOCKSMITH_POLICY_SPIFFE_DENIED" {
		t.Fatalf("expected LOCKSMITH_POLICY_SPIFFE_DENIED, got %+v", errRes.StructuredContent)
	}

	pol.AllowedSPIFFEIDPatterns = []string{}
	_, errRes = handleCheckoutLeaseWithPolicy(lm, "", CheckoutLeaseInput{SecretName: "SAFE_KEY"}, pol)
	if errRes == nil || !errRes.IsError || errRes.StructuredContent.(*ux.UBMCPError).Code != "LOCKSMITH_POLICY_SPIFFE_DENIED" {
		t.Fatalf("expected empty allowed_spiffe_id_patterns to deny implicit default, got %+v", errRes.StructuredContent)
	}
}

func testBehavioralRunSliceAndCA(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", `{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["ROOT_"],"max_cert_ttl_hours":1}`)
	app := NewApp("")
	root := NewRootCmd(app)
	runCmd, _, _ := root.Find([]string{"run"})
	if err := runCmd.Flags().Parse([]string{"--slice", "ROOT_DB_PASSWORD", "--", "/bin/echo", "ok"}); err != nil {
		t.Fatalf("parse run --slice flags: %v", err)
	}
	if runCmd.ArgsLenAtDash() <= 0 {
		t.Fatalf("expected ArgsLenAtDash > 0, got %d", runCmd.ArgsLenAtDash())
	}
	pol, _, err := epvp.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv: %v", err)
	}
	if err := enforceSecretPolicyForCommand(runCmd, runCmd.Flags().Args(), pol); err == nil {
		t.Fatalf("expected run --slice ROOT_DB_PASSWORD -- ... blocked by enforceSecretPolicyForCommand")
	}
	intDoctorCmd, _, _ := root.Find([]string{"integrations", "doctor"})
	if isPolicyExemptCobraCmd(intDoctorCmd) {
		t.Fatalf("nested integrations doctor must NOT be policy-exempt")
	}
	caIssueCmd, _, _ := root.Find([]string{"ca", "issue"})
	if err := caIssueCmd.Flags().Set("days", "0"); err != nil {
		t.Fatalf("set --days 0: %v", err)
	}
	if err := caIssueCmd.RunE(caIssueCmd, nil); err == nil {
		t.Fatalf("expected ca issue --days 0 rejected under max_cert_ttl_hours: 1")
	}
	if err := caIssueCmd.Flags().Set("days", "200000"); err != nil {
		t.Fatalf("set --days 200000: %v", err)
	}
	if err := caIssueCmd.RunE(caIssueCmd, nil); err == nil {
		t.Fatalf("expected ca issue --days 200000 overflow rejected under max_cert_ttl_hours: 1")
	}
	if err := checkCACommandPolicy(48*3600*1e9, "spiffe://bonjo.dev/workload/a"); err == nil {
		t.Fatalf("expected 48h cert TTL rejected under 1h max_cert_ttl_hours")
	}
	if err := checkCACommandPolicy(1*3600*1e9, "spiffe://evil.example/workload/a"); err == nil {
		t.Fatalf("expected disallowed SPIFFE ID rejected in checkCACommandPolicy")
	}
}

func testBehavioralSecretNameChecker(t *testing.T) {
	t.Setenv("BONJOSKI_POLICY_LOCKSMITH", `{"biometric_required":true,"max_lease_duration_minutes":15,"disallowed_secret_prefixes":["ROOT_"],"max_cert_ttl_hours":1}`)
	pol, _, err := epvp.LoadFromEnv()
	if err != nil {
		t.Fatalf("LoadFromEnv: %v", err)
	}
	checker := makeSecretPolicyChecker(pol)
	lm := locksmith.NewLeaseManager(nil, locksmith.LeaseManagerOptions{SecretNameChecker: checker})
	defer lm.Close()
	lResp, lErr := lm.RequestLease(&protocol.LeaseRequest{Version: protocol.ProtocolVersion, Action: protocol.ActionRequestLease, SecretName: "ROOT_API_KEY", LeaseTTL: 60 * 1e9, ClientPID: 1, ProcessStartTime: 1}, nil)
	if lErr != nil || lResp.Status != protocol.StatusDenied || !strings.Contains(lResp.Error, "disallowed_secret_prefixes") {
		t.Fatalf("expected RequestLease denied by SecretNameChecker, got resp=%+v err=%v", lResp, lErr)
	}
	mResp, mErr := lm.MintOpaqueLease(&protocol.MintOpaqueLeaseRequest{Version: protocol.ProtocolVersion, Action: protocol.ActionMintOpaqueLease, SessionID: "sess_test01", SecretName: "ROOT_API_KEY", TargetEnvVar: "ROOT_API_KEY", LeaseTTL: 60 * 1e9, ClientPID: 1, ProcessStartTime: 1}, nil)
	if mErr != nil || mResp.Status != protocol.StatusDenied || !strings.Contains(mResp.Error, "disallowed_secret_prefixes") {
		t.Fatalf("expected MintOpaqueLease denied by SecretNameChecker, got resp=%+v err=%v", mResp, mErr)
	}
	vault := &locksmith.Locksmith{Options: locksmith.Options{SecretNameChecker: checker}}
	if _, gErr := vault.Get("ROOT_API_KEY"); gErr == nil {
		t.Fatalf("expected Locksmith.Get denied by SecretNameChecker")
	}
	if dErr := vault.Delete("ROOT_API_KEY"); dErr == nil {
		t.Fatalf("expected Locksmith.Delete denied by SecretNameChecker")
	}
}
