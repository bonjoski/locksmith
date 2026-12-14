package locksmith

import (
	"bufio"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	WorkstationDoctorSchemaVersion = "locksmith.workstation_doctor.v1"
	DoctorSchemaVersion            = "locksmith.doctor.v2"
)

// CheckStatus represents the itemized outcome of a single doctor check.
type CheckStatus string

const (
	StatusPass    CheckStatus = "PASS"
	StatusWarn    CheckStatus = "WARN"
	StatusFail    CheckStatus = "FAIL"
	StatusSkipped CheckStatus = "SKIPPED" // e.g. headless/non-interactive or unsupported OS
)

// DoctorCheck represents one itemized workstation hygiene or readiness diagnostic.
type DoctorCheck struct {
	ID             string      `json:"id"`
	Category       string      `json:"category"` // "hygiene" | "enclave" | "codesign" | "sockets"
	Status         CheckStatus `json:"status"`
	Title          string      `json:"title"`
	Details        string      `json:"details"`
	Recommendation string      `json:"recommendation,omitempty"`
}

// DoctorReport is the itemized UB-CLI-v2 diagnostic payload returned by `locksmith doctor [--json]`.
type DoctorReport struct {
	SchemaVersion string                      `json:"schema_version"`
	Timestamp     string                      `json:"timestamp"`
	Platform      string                      `json:"platform"`
	HomeDir       string                      `json:"home_dir"`
	Verdict       string                      `json:"verdict"` // "VERIFIED" | "DEGRADED"
	Healthy       bool                        `json:"healthy"`
	Passed        int                         `json:"passed"`
	Warnings      int                         `json:"warnings"`
	Failures      int                         `json:"failures"`
	Skipped       int                         `json:"skipped"`
	ChecksRun     int                         `json:"checks_run"`
	ChecksPassed  int                         `json:"checks_passed"`
	Checks        []DoctorCheck               `json:"checks"`
	Findings      []WorkstationHygieneFinding `json:"findings"`
}

// DoctorOptions configures RunDoctor execution.
type DoctorOptions struct {
	HomeDir        string
	NonInteractive bool
	ExecutablePath string
}

// WorkstationHygieneFinding records a zero-secret workstation credential hygiene issue.
// Raw secret values are NEVER stored; only path, line/key, severity, short SHA-512 prefix,
// and an actionable fix-forward remediation command are emitted.
type WorkstationHygieneFinding struct {
	RuleID         string `json:"rule_id"`
	Severity       string `json:"severity"` // "critical", "high", "medium"
	Category       string `json:"category"` // "ssh", "cloud", "package", "mcp", "shell"
	FilePath       string `json:"file_path"`
	Location       string `json:"location,omitempty"`
	Summary        string `json:"summary"`
	ValueSHA512    string `json:"value_sha512_prefix,omitempty"`
	RemediationCmd string `json:"remediation_cmd"`
}

// WorkstationDoctorReport is the structured JSON report returned by `locksmith doctor --workstation --json`.
type WorkstationDoctorReport struct {
	SchemaVersion string                      `json:"schema_version"`
	Timestamp     string                      `json:"timestamp"`
	HomeDir       string                      `json:"home_dir"`
	Passed        bool                        `json:"passed"`
	ChecksRun     int                         `json:"checks_run"`
	ChecksPassed  int                         `json:"checks_passed"`
	Findings      []WorkstationHygieneFinding `json:"findings"`
}

var (
	shellSecretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|STRIPE_SECRET_KEY|VAULT_TOKEN|GEMINI_API_KEY)\s*=\s*['"]?([^\s'"#]{8,})`),
		regexp.MustCompile(`\b(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|glpat-[A-Za-z0-9_-]{16,})`),
	}
	npmAuthTokenRe = regexp.MustCompile(`(?i)(_authToken|_auth|_password)\s*=\s*([^\s#]+)`)
	netrcPassRe    = regexp.MustCompile(`(?i)\bpassword\s+(\S+)`)
)

// RunWorkstationDoctor performs a read-only, zero-secret-leak audit of local workstation
// SSH keys, permissions, cloud/container/package dotfiles, MCP JSON configs, and shell histories.
func RunWorkstationDoctor(homeDir string) (*WorkstationDoctorReport, error) {
	if strings.TrimSpace(homeDir) == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("workstation doctor: failed to resolve home directory: %w", err)
		}
	}
	homeDir = filepath.Clean(homeDir)

	report := &WorkstationDoctorReport{
		SchemaVersion: WorkstationDoctorSchemaVersion,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		HomeDir:       homeDir,
		Findings:      []WorkstationHygieneFinding{},
	}

	checks := []func(string) []WorkstationHygieneFinding{
		checkSSHDirectoryAndKeys,
		checkPlaintextCloudAndContainerDotfiles,
		checkPlaintextPackageAndDBDotfiles,
		checkPlaintextMCPConfigs,
		checkShellHistoryAndRCExports,
	}

	for _, fn := range checks {
		report.ChecksRun++
		found := fn(homeDir)
		if len(found) == 0 {
			report.ChecksPassed++
		} else {
			report.Findings = append(report.Findings, found...)
		}
	}

	report.Passed = len(report.Findings) == 0
	return report, nil
}

// RunDoctor performs a read-only, itemized audit covering the 5 workstation credential hygiene checks
// plus local hardware enclave availability, macOS code signature & hardened runtime, and
// daemon / SPIFFE Unix socket liveness. It NEVER displays raw secret values and NEVER triggers Touch ID.
func RunDoctor(opts DoctorOptions) (*DoctorReport, error) {
	realHome, _ := os.UserHomeDir()
	homeDir := strings.TrimSpace(opts.HomeDir)
	homeOverridden := false
	if homeDir == "" {
		if realHome == "" {
			var err error
			realHome, err = os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("doctor: failed to resolve home directory: %w", err)
			}
		}
		homeDir = realHome
	} else {
		homeDir = filepath.Clean(homeDir)
		if realHome == "" || filepath.Clean(realHome) != homeDir {
			homeOverridden = true
		}
	}
	homeDir = filepath.Clean(homeDir)

	report := &DoctorReport{
		SchemaVersion: DoctorSchemaVersion,
		Timestamp:     time.Now().UTC().Format(time.RFC3339),
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		HomeDir:       homeDir,
		Checks:        make([]DoctorCheck, 0, 9),
		Findings:      []WorkstationHygieneFinding{},
	}

	hygieneDefs := []struct {
		id         string
		title      string
		cleanMsg   string
		checkFn    func(string) []WorkstationHygieneFinding
	}{
		{
			id:       "hygiene-ssh-keys",
			title:    "SSH directory & private keys",
			cleanMsg: "No permissive or unencrypted ~/.ssh/id_* private keys found",
			checkFn:  checkSSHDirectoryAndKeys,
		},
		{
			id:       "hygiene-cloud-dotfiles",
			title:    "Cloud & container dotfiles",
			cleanMsg: "No plaintext AWS, Docker, or Terraform credentials detected",
			checkFn:  checkPlaintextCloudAndContainerDotfiles,
		},
		{
			id:       "hygiene-package-dotfiles",
			title:    "Package & database dotfiles",
			cleanMsg: "No plaintext npm, PyPI, netrc, git-credentials, cargo/gem, or pgpass tokens detected",
			checkFn:  checkPlaintextPackageAndDBDotfiles,
		},
		{
			id:       "hygiene-mcp-configs",
			title:    "MCP client configs",
			cleanMsg: "No plaintext secrets found in local Claude, Cursor, or Antigravity MCP JSON configs",
			checkFn:  checkPlaintextMCPConfigs,
		},
		{
			id:       "hygiene-shell-history",
			title:    "Shell history & RC files",
			cleanMsg: "No plaintext API tokens or exports detected in shell histories or RC files",
			checkFn:  checkShellHistoryAndRCExports,
		},
	}

	for _, def := range hygieneDefs {
		found := def.checkFn(homeDir)
		if len(found) == 0 {
			report.Checks = append(report.Checks, DoctorCheck{
				ID:       def.id,
				Category: "hygiene",
				Status:   StatusPass,
				Title:    def.title,
				Details:  def.cleanMsg,
			})
		} else {
			report.Findings = append(report.Findings, found...)
			report.Checks = append(report.Checks, DoctorCheck{
				ID:             def.id,
				Category:       "hygiene",
				Status:         StatusFail,
				Title:          def.title,
				Details:        fmt.Sprintf("%d finding(s): %s", len(found), found[0].Summary),
				Recommendation: found[0].RemediationCmd,
			})
		}
	}

	// Local readiness checks (read-only, zero Touch ID prompts, honest SKIPPED when unprobed)
	report.Checks = append(report.Checks,
		checkEnclaveHardwareAvailability(opts.NonInteractive, homeOverridden),
		checkMacOSCodeSignature(opts.ExecutablePath, opts.NonInteractive, homeOverridden),
		checkDaemonSocketLiveness(homeDir, homeOverridden),
		checkSpiffeSocketLiveness(homeDir),
	)

	for _, c := range report.Checks {
		report.ChecksRun++
		switch c.Status {
		case StatusPass:
			report.Passed++
			report.ChecksPassed++
		case StatusWarn:
			report.Warnings++
		case StatusFail:
			report.Failures++
		case StatusSkipped:
			report.Skipped++
		}
	}
	report.Healthy = report.Failures == 0
	if report.Failures == 0 && report.Warnings == 0 {
		report.Verdict = "VERIFIED"
	} else {
		report.Verdict = "DEGRADED"
	}
	return report, nil
}

func checkEnclaveHardwareAvailability(nonInteractive, homeOverridden bool) DoctorCheck {
	check := DoctorCheck{
		ID:       "enclave-hardware-availability",
		Category: "enclave",
		Title:    "Hardware enclave availability",
	}
	if nonInteractive || homeOverridden {
		check.Status = StatusSkipped
		check.Details = "Enclave hardware probe skipped in headless/non-interactive or synthetic-HOME run (0 Touch ID prompts)"
		check.Recommendation = "Run 'locksmith doctor' interactively on your local workstation to verify enclave readiness"
		return check
	}
	status, details, rec := probeLocalEnclaveReadOnly()
	check.Status = status
	check.Details = details
	check.Recommendation = rec
	return check
}

func checkMacOSCodeSignature(exePath string, nonInteractive, homeOverridden bool) DoctorCheck {
	check := DoctorCheck{
		ID:       "macos-code-signature",
		Category: "codesign",
		Title:    "macOS code signature & hardened runtime",
	}
	if runtime.GOOS != "darwin" {
		check.Status = StatusSkipped
		check.Details = fmt.Sprintf("macOS code signature check does not apply on %s", runtime.GOOS)
		return check
	}
	if nonInteractive && homeOverridden {
		check.Status = StatusSkipped
		check.Details = "macOS code signature verification skipped in headless synthetic-HOME run"
		check.Recommendation = "Run 'locksmith doctor' against the installed Homebrew binary to verify Developer ID code signing"
		return check
	}
	return evaluateMacOSCodeSignature(InspectExecutableSignature(exePath))
}

func evaluateMacOSCodeSignature(sig BinarySignatureInfo) DoctorCheck {
	check := DoctorCheck{
		ID:       "macos-code-signature",
		Category: "codesign",
		Title:    "macOS code signature & hardened runtime",
	}
	const fixLocalOrTap = "Run 'make sign' (for local source builds) or reinstall from 'brew reinstall bonjoski/tap/locksmith'"

	switch {
	case !sig.Inspected:
		check.Status = StatusSkipped
		check.Details = detailOrFallback(sig.Detail, "Unable to inspect Mach-O code signature")
		check.Recommendation = "Inspect codesigning with 'codesign -dvv $(which locksmith)'"
	case sig.Codesigned && !sig.ValidSignature:
		check.Status = StatusFail
		check.Details = detailOrFallback(sig.Detail, fmt.Sprintf("Mach-O code signature failed validation (OSStatus %d)", sig.ValidityStatus))
		check.Recommendation = "Code signature failed validation; reinstall via 'brew reinstall bonjoski/tap/locksmith' or rebuild and run 'make sign'"
	case !sig.Codesigned:
		check.Status = StatusWarn
		check.Details = detailOrFallback(sig.Detail, "Mach-O binary is unsigned")
		check.Recommendation = fixLocalOrTap
	case sig.AdHoc:
		check.Status = StatusWarn
		check.Details = detailOrFallback(sig.Detail, "Mach-O binary is ad-hoc signed (no Team ID)")
		check.Recommendation = fixLocalOrTap
	case sig.DeveloperID || sig.AppleDevelopment:
		applyAppleSignedEvaluation(&check, sig, fixLocalOrTap)
	default:
		check.Status = StatusWarn
		check.Details = detailOrFallback(sig.Detail, fmt.Sprintf("Mach-O binary is signed with an untrusted/non-Apple certificate (TeamID=%q, flags=0x%x)", sig.TeamID, sig.Flags))
		check.Recommendation = "Sign with an Apple Developer ID / Apple Development certificate via 'make sign' (for local source builds) or reinstall from 'brew reinstall bonjoski/tap/locksmith'"
	}
	return check
}

func applyAppleSignedEvaluation(check *DoctorCheck, sig BinarySignatureInfo, fixHint string) {
	certKind := appleCertKind(sig)
	if sig.TeamID != "" && sig.HardenedRuntime {
		check.Status = StatusPass
		check.Details = fmt.Sprintf("Signed with %s (%s) and Hardened Runtime; using login keychain + LocalAuthentication", certKind, sig.TeamID)
		return
	}
	check.Status = StatusWarn
	fallback := fmt.Sprintf("Signed with %s (%s) without Hardened Runtime (flags=0x%x, missing 0x10000(runtime))", certKind, sig.TeamID, sig.Flags)
	if sig.TeamID == "" {
		fallback = fmt.Sprintf("Signed with %s without Team ID (flags=0x%x)", certKind, sig.Flags)
	}
	check.Details = detailOrFallback(sig.Detail, fallback)
	check.Recommendation = fixHint
}

func appleCertKind(sig BinarySignatureInfo) string {
	if sig.AppleDevelopment && !sig.DeveloperID {
		return "Apple Development"
	}
	return "Developer ID"
}

func detailOrFallback(detail, fallback string) string {
	if detail != "" {
		return detail
	}
	return fallback
}

func checkDaemonSocketLiveness(homeDir string, homeOverridden bool) DoctorCheck {
	check := DoctorCheck{
		ID:       "daemon-socket-liveness",
		Category: "sockets",
		Title:    "Resident daemon Unix socket liveness",
	}
	sockPath := findDaemonSocketCandidate(homeDir, homeOverridden)
	if sockPath == "" {
		check.Status = StatusSkipped
		check.Details = "[OPTIONAL] Daemon socket not present under ~/.locksmith/ (not required for basic add/migrate/run)"
		check.Recommendation = "Optional: run 'locksmith daemon start' to enable the 300s amortized lease daemon"
		return check
	}
	staleHint := "locksmith daemon gc"
	if filepath.Clean(sockPath) != filepath.Clean(DefaultSocketPath()) {
		staleHint = fmt.Sprintf("locksmith daemon gc --socket %s", sockPath)
	}
	return inspectUnixSocketCheck(check, sockPath, homeDir, staleHint)
}

func findDaemonSocketCandidate(homeDir string, homeOverridden bool) string {
	candidates := make([]string, 0, 5)
	if !homeOverridden {
		for _, envKey := range []string{"LOCKSMITH_SOCKET", "LOCKSMITH_SOCK"} {
			if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
				candidates = append(candidates, filepath.Clean(v))
			}
		}
	}
	candidates = append(candidates,
		filepath.Join(homeDir, ".locksmith", "locksmithd.sock"),
		filepath.Join(homeDir, ".locksmith", "locksmith.sock"),
	)
	for _, c := range candidates {
		if _, err := os.Lstat(c); err == nil {
			return c
		}
	}
	// Fallback socket path matching DefaultSocketPath(): only consider if owned by current UID
	// so another local user on a shared host cannot DoS doctor via shared temp dir entries.
	if !homeOverridden && runtime.GOOS != "windows" {
		tmpSock := filepath.Join(os.TempDir(), fmt.Sprintf("locksmithd-%d.sock", os.Getuid()))
		if info, err := os.Lstat(tmpSock); err == nil {
			if owned, _, _ := socketOwnedByCurrentUser(info); owned && info.Mode()&os.ModeSymlink == 0 {
				return tmpSock
			}
		}
	}
	return ""
}

func checkSpiffeSocketLiveness(homeDir string) DoctorCheck {
	check := DoctorCheck{
		ID:       "spiffe-socket-liveness",
		Category: "sockets",
		Title:    "SPIFFE Workload API socket liveness",
	}
	sockPath := filepath.Join(homeDir, ".locksmith", "spiffe.sock")
	if _, err := os.Lstat(sockPath); err != nil {
		check.Status = StatusSkipped
		check.Details = "[OPTIONAL] SPIFFE Workload API socket ~/.locksmith/spiffe.sock not present (not required for basic add/migrate/run)"
		check.Recommendation = "Optional: run 'locksmith ca serve-spiffe' to start the SPIFFE Workload API daemon"
		return check
	}
	return inspectUnixSocketCheck(check, sockPath, homeDir, "locksmith ca serve-spiffe")
}

func resolveConfinedSocketPath(check DoctorCheck, sockPath, homeDir, staleHint string, info os.FileInfo) (string, os.FileInfo, *DoctorCheck) {
	if info.Mode()&os.ModeSymlink == 0 {
		return sockPath, info, nil
	}
	resolved, rErr := filepath.EvalSymlinks(sockPath)
	if rErr != nil {
		check.Status = StatusWarn
		check.Details = fmt.Sprintf("Socket symlink %s is dangling or unreadable", sockPath)
		check.Recommendation = staleHint
		return "", nil, &check
	}
	lockDir := filepath.Clean(filepath.Join(homeDir, ".locksmith"))
	if canonicalLockDir, cErr := filepath.EvalSymlinks(lockDir); cErr == nil && canonicalLockDir != "" {
		lockDir = filepath.Clean(canonicalLockDir)
	}
	if !strings.HasPrefix(filepath.Clean(resolved), lockDir+string(filepath.Separator)) {
		check.Status = StatusFail
		check.Details = fmt.Sprintf("Refused socket symlink %s pointing outside ~/.locksmith/", sockPath)
		check.Recommendation = fmt.Sprintf("Inspect and remove unexpected symlink %s", sockPath)
		return "", nil, &check
	}
	targetInfo, err := os.Lstat(resolved)
	if err != nil {
		check.Status = StatusWarn
		check.Details = fmt.Sprintf("Socket target %s is unreadable", resolved)
		check.Recommendation = staleHint
		return "", nil, &check
	}
	return resolved, targetInfo, nil
}

func inspectUnixSocketCheck(check DoctorCheck, sockPath, homeDir, staleHint string) DoctorCheck {
	info, err := os.Lstat(sockPath)
	if err != nil {
		check.Status = StatusSkipped
		check.Details = fmt.Sprintf("Socket %s is not present", sockPath)
		return check
	}

	targetPath, targetInfo, early := resolveConfinedSocketPath(check, sockPath, homeDir, staleHint, info)
	if early != nil {
		return *early
	}
	if targetInfo.Mode()&os.ModeSocket == 0 {
		check.Status = StatusWarn
		check.Details = fmt.Sprintf("Path %s exists but is not a Unix domain socket", targetPath)
		check.Recommendation = fmt.Sprintf("Inspect non-socket file at %s", targetPath)
		return check
	}
	if owned, gotUID, wantUID := socketOwnedByCurrentUser(targetInfo); !owned {
		check.Status = StatusFail
		check.Details = fmt.Sprintf("Refused socket %s owned by UID %d (expected %d)", targetPath, gotUID, wantUID)
		check.Recommendation = fmt.Sprintf("Inspect ownership of %s or unset LOCKSMITH_SOCKET", targetPath)
		return check
	}
	if runtime.GOOS != "windows" && targetInfo.Mode().Perm()&0077 != 0 {
		check.Status = StatusFail
		check.Details = fmt.Sprintf("Socket %s has overly permissive mode %04o (expected 0600)", targetPath, targetInfo.Mode().Perm())
		check.Recommendation = fmt.Sprintf("chmod 600 %s", targetPath)
		return check
	}
	return probeUnixSocketLive(check, targetPath, targetInfo, staleHint)
}

func probeUnixSocketLive(check DoctorCheck, targetPath string, info os.FileInfo, staleHint string) DoctorCheck {
	// Re-verify Lstat invariants immediately before dialing to minimize TOCTOU swap exposure.
	recheck, rErr := os.Lstat(targetPath)
	if rErr != nil || recheck.Mode()&os.ModeSymlink != 0 || recheck.Mode()&os.ModeSocket == 0 {
		check.Status = StatusFail
		check.Details = fmt.Sprintf("Socket %s changed unexpectedly before liveness probe", targetPath)
		check.Recommendation = fmt.Sprintf("Inspect %s and run '%s'", targetPath, staleHint)
		return check
	}
	if owned, _, _ := socketOwnedByCurrentUser(recheck); !owned {
		check.Status = StatusFail
		check.Details = fmt.Sprintf("Socket %s ownership changed unexpectedly before liveness probe", targetPath)
		check.Recommendation = fmt.Sprintf("Inspect ownership of %s", targetPath)
		return check
	}

	conn, dErr := net.DialTimeout("unix", targetPath, 50*time.Millisecond)
	if dErr != nil {
		check.Status = StatusWarn
		check.Details = fmt.Sprintf("Socket %s exists (0600) but daemon is not accepting connections (stale socket)", targetPath)
		check.Recommendation = fmt.Sprintf("Run '%s' to clean up or restart", staleHint)
		return check
	}
	_ = conn.Close()

	check.Status = StatusPass
	check.Details = fmt.Sprintf("Socket %s is live and owner-only (%04o)", targetPath, info.Mode().Perm())
	return check
}

func sha512Prefix8(s string) string {
	sum := sha512.Sum512([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func checkSSHDirectoryAndKeys(homeDir string) []WorkstationHygieneFinding {
	var findings []WorkstationHygieneFinding
	sshDir := filepath.Join(homeDir, ".ssh")
	fi, err := os.Lstat(sshDir)
	if err != nil {
		return nil
	}
	if runtime.GOOS != "windows" && fi.IsDir() && fi.Mode().Perm()&0077 != 0 {
		findings = append(findings, WorkstationHygieneFinding{
			RuleID:         "LOCKSMITH-WS-SSH-DIR-PERM",
			Severity:       "high",
			Category:       "ssh",
			FilePath:       sshDir,
			Summary:        fmt.Sprintf("~/.ssh permissions are overly permissive (%04o; expected 0700)", fi.Mode().Perm()),
			RemediationCmd: fmt.Sprintf("chmod 700 %s", sshDir),
		})
	}

	entries, err := os.ReadDir(sshDir)
	if err != nil {
		return findings
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasPrefix(name, "id_") || strings.HasSuffix(name, ".pub") {
			continue
		}
		findings = append(findings, inspectSSHPrivateKey(filepath.Join(sshDir, name), name)...)
	}

	return findings
}

func inspectSSHPrivateKey(fullPath, name string) []WorkstationHygieneFinding {
	info, err := os.Lstat(fullPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}

	var findings []WorkstationHygieneFinding
	shortName := strings.TrimPrefix(name, "id_")
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		findings = append(findings, WorkstationHygieneFinding{
			RuleID:         "LOCKSMITH-WS-SSH-KEY-PERM",
			Severity:       "critical",
			Category:       "ssh",
			FilePath:       fullPath,
			Summary:        fmt.Sprintf("SSH private key %s has permissive mode %04o (expected 0600)", name, info.Mode().Perm()),
			RemediationCmd: fmt.Sprintf("chmod 600 %s && locksmith agent migrate %s %s --shred", fullPath, shortName, fullPath),
		})
	}

	data, rErr := os.ReadFile(fullPath)
	if rErr != nil {
		return findings
	}
	defer func() {
		for i := range data {
			data[i] = 0
		}
	}()

	if bytesContainPrivateKeyHeader(data) {
		if _, parseErr := ssh.ParseRawPrivateKey(data); parseErr == nil {
			findings = append(findings, WorkstationHygieneFinding{
				RuleID:         "LOCKSMITH-WS-SSH-UNENCRYPTED",
				Severity:       "critical",
				Category:       "ssh",
				FilePath:       fullPath,
				Summary:        fmt.Sprintf("Unencrypted SSH private key %s stored in plaintext on disk", name),
				ValueSHA512:    sha512Prefix8(string(data)),
				RemediationCmd: fmt.Sprintf("locksmith agent migrate %s %s --shred", shortName, fullPath),
			})
		}
	}
	return findings
}

func bytesContainPrivateKeyHeader(b []byte) bool {
	s := string(b)
	return strings.Contains(s, "BEGIN OPENSSH PRIVATE KEY") ||
		strings.Contains(s, "BEGIN RSA PRIVATE KEY") ||
		strings.Contains(s, "BEGIN EC PRIVATE KEY") ||
		strings.Contains(s, "BEGIN PRIVATE KEY")
}

func checkPlaintextCloudAndContainerDotfiles(homeDir string) []WorkstationHygieneFinding {
	var findings []WorkstationHygieneFinding
	findings = append(findings, checkAWSCredentialsDotfile(homeDir)...)
	findings = append(findings, checkDockerConfigDotfile(homeDir)...)
	findings = append(findings, checkTerraformCredentialsDotfile(homeDir)...)
	return findings
}

func checkAWSCredentialsDotfile(homeDir string) []WorkstationHygieneFinding {
	awsCreds := filepath.Join(homeDir, ".aws", "credentials")
	lines, err := readFileLinesSafe(awsCreds)
	if err != nil {
		return nil
	}
	for idx, line := range lines {
		k, v, ok := parseSimpleYAMLKV(line)
		if !ok {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if (lk == "aws_secret_access_key" || lk == "aws_session_token") && stringLooksPlaintextSecret(v) {
			return []WorkstationHygieneFinding{{
				RuleID:         "LOCKSMITH-WS-AWS-PLAINTEXT",
				Severity:       "critical",
				Category:       "cloud",
				FilePath:       awsCreds,
				Location:       fmt.Sprintf("line %d (%s)", idx+1, lk),
				Summary:        "Plaintext AWS secret key detected in ~/.aws/credentials",
				ValueSHA512:    sha512Prefix8(v),
				RemediationCmd: "locksmith add aws/default/secret_access_key && configure credential_process = locksmith aws-creds default",
			}}
		}
	}
	return nil
}

func checkDockerConfigDotfile(homeDir string) []WorkstationHygieneFinding {
	dockerCfg := filepath.Join(homeDir, ".docker", "config.json")
	raw, err := os.ReadFile(dockerCfg)
	if err != nil {
		return nil
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	var parsed struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	var findings []WorkstationHygieneFinding
	for reg, entry := range parsed.Auths {
		if strings.TrimSpace(entry.Auth) == "" {
			continue
		}
		findings = append(findings, WorkstationHygieneFinding{
			RuleID:         "LOCKSMITH-WS-DOCKER-PLAINTEXT",
			Severity:       "high",
			Category:       "cloud",
			FilePath:       dockerCfg,
			Location:       fmt.Sprintf("auths.%s.auth", reg),
			Summary:        fmt.Sprintf("Base64-encoded plaintext Docker credential for %s in ~/.docker/config.json", reg),
			ValueSHA512:    sha512Prefix8(entry.Auth),
			RemediationCmd: `set "credsStore": "locksmith" in ~/.docker/config.json and remove auths.*.auth`,
		})
	}
	return findings
}

func checkTerraformCredentialsDotfile(homeDir string) []WorkstationHygieneFinding {
	tfCreds := filepath.Join(homeDir, ".terraform.d", "credentials.tfrc.json")
	raw, err := os.ReadFile(tfCreds)
	if err != nil {
		return nil
	}
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	var parsed struct {
		Credentials map[string]map[string]any `json:"credentials"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	var findings []WorkstationHygieneFinding
	for host, fields := range parsed.Credentials {
		if tok, ok := fields["token"].(string); ok && stringLooksPlaintextSecret(tok) {
			findings = append(findings, WorkstationHygieneFinding{
				RuleID:         "LOCKSMITH-WS-TERRAFORM-PLAINTEXT",
				Severity:       "high",
				Category:       "cloud",
				FilePath:       tfCreds,
				Location:       fmt.Sprintf("credentials.%s.token", host),
				Summary:        fmt.Sprintf("Plaintext Terraform registry token for %s on disk", host),
				ValueSHA512:    sha512Prefix8(tok),
				RemediationCmd: "locksmith integrations doctor terraform && migrate token to Locksmith",
			})
		}
	}
	return findings
}

func checkPlaintextPackageAndDBDotfiles(homeDir string) []WorkstationHygieneFinding {
	var findings []WorkstationHygieneFinding
	findings = append(findings, checkNpmrcDotfile(homeDir)...)
	findings = append(findings, checkPypircDotfile(homeDir)...)
	findings = append(findings, checkNetrcDotfile(homeDir)...)
	findings = append(findings, checkGitCredentialsDotfile(homeDir)...)
	findings = append(findings, checkCargoAndGemDotfiles(homeDir)...)
	findings = append(findings, checkPgpassDotfile(homeDir)...)
	return findings
}

func checkNpmrcDotfile(homeDir string) []WorkstationHygieneFinding {
	npmrc := filepath.Join(homeDir, ".npmrc")
	lines, err := readFileLinesSafe(npmrc)
	if err != nil {
		return nil
	}
	var findings []WorkstationHygieneFinding
	for idx, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		m := npmAuthTokenRe.FindStringSubmatch(trim)
		if len(m) != 3 {
			continue
		}
		val := strings.TrimSpace(m[2])
		if val != "" && !strings.HasPrefix(val, "${") && !strings.HasPrefix(val, "locksmith://") {
			findings = append(findings, WorkstationHygieneFinding{
				RuleID:         "LOCKSMITH-WS-NPMRC-PLAINTEXT",
				Severity:       "high",
				Category:       "package",
				FilePath:       npmrc,
				Location:       fmt.Sprintf("line %d (%s)", idx+1, m[1]),
				Summary:        "Plaintext npm registry token in ~/.npmrc",
				ValueSHA512:    sha512Prefix8(val),
				RemediationCmd: "locksmith add npm/token && use ${NPM_TOKEN} via locksmith run -- npm",
			})
		}
	}
	return findings
}

func checkPypircDotfile(homeDir string) []WorkstationHygieneFinding {
	pypirc := filepath.Join(homeDir, ".pypirc")
	lines, err := readFileLinesSafe(pypirc)
	if err != nil {
		return nil
	}
	var findings []WorkstationHygieneFinding
	for idx, line := range lines {
		k, v, ok := parseSimpleYAMLKV(line)
		if ok && strings.EqualFold(k, "password") && stringLooksPlaintextSecret(v) {
			findings = append(findings, WorkstationHygieneFinding{
				RuleID:         "LOCKSMITH-WS-PYPIRC-PLAINTEXT",
				Severity:       "high",
				Category:       "package",
				FilePath:       pypirc,
				Location:       fmt.Sprintf("line %d (password)", idx+1),
				Summary:        "Plaintext PyPI password/token in ~/.pypirc",
				ValueSHA512:    sha512Prefix8(v),
				RemediationCmd: "locksmith add pypi/token && remove password from ~/.pypirc",
			})
		}
	}
	return findings
}

func checkNetrcDotfile(homeDir string) []WorkstationHygieneFinding {
	netrc := filepath.Join(homeDir, ".netrc")
	lines, err := readFileLinesSafe(netrc)
	if err != nil {
		return nil
	}
	var findings []WorkstationHygieneFinding
	for idx, line := range lines {
		if m := netrcPassRe.FindStringSubmatch(line); len(m) == 2 && stringLooksPlaintextSecret(m[1]) {
			findings = append(findings, WorkstationHygieneFinding{
				RuleID:         "LOCKSMITH-WS-NETRC-PLAINTEXT",
				Severity:       "high",
				Category:       "package",
				FilePath:       netrc,
				Location:       fmt.Sprintf("line %d (password)", idx+1),
				Summary:        "Plaintext password in ~/.netrc",
				ValueSHA512:    sha512Prefix8(m[1]),
				RemediationCmd: "migrate credentials from ~/.netrc into Locksmith and shred ~/.netrc",
			})
		}
	}
	return findings
}

func checkGitCredentialsDotfile(homeDir string) []WorkstationHygieneFinding {
	gitCreds := filepath.Join(homeDir, ".git-credentials")
	lines, err := readFileLinesSafe(gitCreds)
	if err != nil {
		return nil
	}
	for idx, line := range lines {
		t := strings.TrimSpace(line)
		if t != "" && !strings.HasPrefix(t, "#") && strings.Contains(t, "://") && strings.Contains(t, "@") {
			return []WorkstationHygieneFinding{{
				RuleID:         "LOCKSMITH-WS-GIT-CREDENTIALS",
				Severity:       "critical",
				Category:       "package",
				FilePath:       gitCreds,
				Location:       fmt.Sprintf("line %d", idx+1),
				Summary:        "Plaintext Git credentials stored in ~/.git-credentials",
				ValueSHA512:    sha512Prefix8(t),
				RemediationCmd: "git config --global credential.helper locksmith && rm -P ~/.git-credentials",
			}}
		}
	}
	return nil
}

func checkCargoAndGemDotfiles(homeDir string) []WorkstationHygieneFinding {
	var findings []WorkstationHygieneFinding
	for _, rel := range []string{
		filepath.Join(".cargo", "credentials"),
		filepath.Join(".cargo", "credentials.toml"),
		filepath.Join(".gem", "credentials"),
	} {
		p := filepath.Join(homeDir, rel)
		lines, err := readFileLinesSafe(p)
		if err != nil {
			continue
		}
		for idx, line := range lines {
			k, v, ok := parseSimpleYAMLKV(line)
			lk := strings.ToLower(strings.TrimSpace(k))
			if ok && (strings.Contains(lk, "token") || strings.Contains(lk, "api_key")) && stringLooksPlaintextSecret(v) {
				findings = append(findings, WorkstationHygieneFinding{
					RuleID:         "LOCKSMITH-WS-PKG-CREDENTIALS",
					Severity:       "high",
					Category:       "package",
					FilePath:       p,
					Location:       fmt.Sprintf("line %d (%s)", idx+1, lk),
					Summary:        fmt.Sprintf("Plaintext registry credential in ~/%s", filepath.ToSlash(rel)),
					ValueSHA512:    sha512Prefix8(v),
					RemediationCmd: fmt.Sprintf("import into Locksmith and remove plaintext token from %s", p),
				})
				break
			}
		}
	}
	return findings
}

func checkPgpassDotfile(homeDir string) []WorkstationHygieneFinding {
	pgpass := filepath.Join(homeDir, ".pgpass")
	lines, err := readFileLinesSafe(pgpass)
	if err != nil {
		return nil
	}
	for idx, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if parts := strings.Split(t, ":"); len(parts) >= 5 && strings.TrimSpace(parts[4]) != "" {
			return []WorkstationHygieneFinding{{
				RuleID:         "LOCKSMITH-WS-PGPASS-PLAINTEXT",
				Severity:       "high",
				Category:       "package",
				FilePath:       pgpass,
				Location:       fmt.Sprintf("line %d", idx+1),
				Summary:        "Plaintext PostgreSQL password detected in ~/.pgpass",
				ValueSHA512:    sha512Prefix8(parts[4]),
				RemediationCmd: "store PGPASSWORD in Locksmith and run psql via locksmith run -- psql",
			}}
		}
	}
	return nil
}

func checkPlaintextMCPConfigs(homeDir string) []WorkstationHygieneFinding {
	var findings []WorkstationHygieneFinding
	candidates := []string{
		filepath.Join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(homeDir, ".config", "claude", "claude_desktop_config.json"),
		filepath.Join(homeDir, ".cursor", "mcp.json"),
		filepath.Join(homeDir, ".gemini", "antigravity", "mcp_config.json"),
	}

	aiProf := defaultIntegrationHardeningProfiles["ai"]
	for _, p := range candidates {
		found, err := findPlaintextInFile(p, aiProf)
		if err != nil {
			continue
		}
		for _, f := range found {
			findings = append(findings, WorkstationHygieneFinding{
				RuleID:         "LOCKSMITH-WS-MCP-PLAINTEXT",
				Severity:       "high",
				Category:       "mcp",
				FilePath:       f.FilePath,
				Location:       f.KeyPath,
				Summary:        fmt.Sprintf("Plaintext secret key %q in MCP config %s", f.KeyPath, filepath.Base(f.FilePath)),
				RemediationCmd: "locksmith mcp wrap -- <mcp-server-cmd>  # replace plaintext env secret with locksmith:// ref",
			})
		}
	}
	return findings
}

func checkShellHistoryAndRCExports(homeDir string) []WorkstationHygieneFinding {
	var findings []WorkstationHygieneFinding
	targets := []string{
		".zsh_history",
		".bash_history",
		".zshrc",
		".zshenv",
		".bashrc",
	}

	for _, rel := range targets {
		p := filepath.Join(homeDir, rel)
		lines, err := readFileLinesSafe(p)
		if err != nil {
			continue
		}
		for idx, line := range lines {
			trim := strings.TrimSpace(line)
			if trim == "" || strings.HasPrefix(trim, "#") {
				continue
			}
			for _, re := range shellSecretPatterns {
				if m := re.FindStringSubmatch(trim); len(m) > 0 {
					val := m[len(m)-1]
					if strings.HasPrefix(val, "$") || strings.HasPrefix(val, "locksmith://") {
						continue
					}
					findings = append(findings, WorkstationHygieneFinding{
						RuleID:         "LOCKSMITH-WS-SHELL-SECRET",
						Severity:       "high",
						Category:       "shell",
						FilePath:       p,
						Location:       fmt.Sprintf("line %d", idx+1),
						Summary:        fmt.Sprintf("Plaintext secret token or export detected in ~/%s", rel),
						ValueSHA512:    sha512Prefix8(val),
						RemediationCmd: fmt.Sprintf("scrub line %d in %s and inject secrets dynamically via locksmith run", idx+1, p),
					})
					break
				}
			}
		}
	}
	return findings
}

func readFileLinesSafe(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines, scanner.Err()
}
