// Package buildkit implements ephemeral, zero-disk Docker BuildKit secret injection
// (`DOCKER_BUILDKIT=1 docker build --secret id=<id>,env=LOCKSMITH_BK_<N>`) backed
// by Locksmith's amortized biometric session lease.
//
// Security invariants:
//   - Zero plaintext secret files (.env, temp files) written to the workspace or /tmp.
//   - Strict BuildKit secret ID validation (prevents option injection via commas/src=).
//   - Default-deny rejection of all caller-supplied --secret / --ssh / --builder / -H flags
//     and non-local DOCKER_HOST endpoints (unless AllowRemoteDaemon is explicitly set).
//   - Broad unanchored --build-arg smuggling detection (key segments, secret prefixes,
//     and post-fetch byte matching against leased secrets).
//   - Immediate post-Start zeroization of mutable []byte secret buffers via
//     slice.ExplicitBzero + clearing cmd.Env references, with OS signal forwarding
//     (Note: Go os/exec requires []string for execve env, so immutable string backing
//     arrays exist briefly inside the child-spawn window before GC).
package buildkit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/bonjoski/locksmith/v2/pkg/slice"
)

const (
	// ReservedEnvPrefix is the ephemeral child environment prefix bound to BuildKit --secret.
	ReservedEnvPrefix = "LOCKSMITH_BK_"
	maxSecretsPerCall = 32
)

var (
	// ErrInvalidSecretSpec indicates a malformed --secret id=vault/key mapping.
	ErrInvalidSecretSpec = errors.New("buildkit: invalid secret specification")
	// ErrDuplicateSecretID indicates two --secret flags reused the same BuildKit secret ID.
	ErrDuplicateSecretID = errors.New("buildkit: duplicate BuildKit secret ID")
	// ErrBuildArgSecretSmuggling indicates --build-arg attempted to pass a credential or secret ID.
	ErrBuildArgSecretSmuggling = errors.New("buildkit: --build-arg secret smuggling rejected (use --secret instead)")
	// ErrDisallowedDockerFlag indicates caller docker args contained a forbidden --secret/--ssh/--builder/-H flag.
	ErrDisallowedDockerFlag = errors.New("buildkit: caller --secret, --ssh, --builder, and --host flags are disallowed")
	// ErrRemoteDockerHost indicates DOCKER_HOST points to a non-local remote daemon.
	ErrRemoteDockerHost = errors.New("buildkit: non-local DOCKER_HOST rejected (secrets must not leave local daemon)")
	// ErrTooManySecrets indicates more than maxSecretsPerCall secrets were requested.
	ErrTooManySecrets = errors.New("buildkit: too many secrets requested")
	// ErrSecretContainsNUL indicates a leased secret contains a NUL byte incompatible with POSIX env vars.
	ErrSecretContainsNUL = errors.New("buildkit: secret value contains NUL byte unsupported by BuildKit env transport")
	// ErrSecretNotFoundOrUncached indicates the vault returned nil (missing key or cold non-interactive cache).
	ErrSecretNotFoundOrUncached = errors.New("buildkit: secret not found or biometric session lease required")
	// ErrDockerNotFound indicates the docker CLI executable could not be found on PATH.
	ErrDockerNotFound = errors.New("buildkit: docker binary not found on PATH")

	reValidSecretID  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
	reSensitiveKey   = regexp.MustCompile(`(?i)(?:SECRET|TOKEN|PASS(?:WORD|WD)?|(?:^|[_-])PWD(?:$|[_-])|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|AUTH|CRED(?:ENTIAL)?|(?:^|[_-])PAT(?:$|[_-])|BEARER|JWT|COOKIE|DSN|DATABASE[_-]?URL|SIGNING[_-]?KEY)`)
	reSensitiveValue = regexp.MustCompile(`(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_[a-zA-Z0-9_]{20,}|glpat-[a-zA-Z0-9_-]{16,}|sk-(?:ant-|proj-|svcacct-|admin-)?[a-zA-Z0-9_-]{20,}|xox[baprs]-[0-9a-zA-Z-]{10,}|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)`)
)

// SecretSpec binds a BuildKit `--mount=type=secret,id=<ID>` identifier to a Locksmith vault key.
type SecretSpec struct {
	ID       string
	VaultKey string
}

// SecretFetcher retrieves a raw secret byte slice from Locksmith.
// Ownership of the returned []byte transfers to Run, which zeroizes it immediately after Start().
type SecretFetcher func(vaultKey string) ([]byte, error)

// CommandFactory constructs an *exec.Cmd (injectable for unit/adversarial tests).
type CommandFactory func(ctx context.Context, name string, args ...string) *exec.Cmd

// Options controls a `locksmith docker-build` invocation.
type Options struct {
	DockerBin         string // Test-only override; CLI always resolves trusted `docker` from PATH.
	UseBuildx         bool
	AllowRemoteDaemon bool
	Secrets           []SecretSpec
	DockerArgs        []string
	BaseEnv           []string
	Stdin             io.Reader
	Stdout            io.Writer
	Stderr            io.Writer
	Fetcher           SecretFetcher
	CommandContext    CommandFactory
}

// ParseSecretSpec parses `<id>=<vault-key>` (or `<id>` shorthand where ID == VaultKey).
func ParseSecretSpec(raw string) (SecretSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return SecretSpec{}, fmt.Errorf("%w: empty specification", ErrInvalidSecretSpec)
	}
	id, key, hasEq := strings.Cut(trimmed, "=")
	if !hasEq {
		key = id
	}
	id = strings.TrimSpace(id)
	key = strings.TrimSpace(key)
	if !reValidSecretID.MatchString(id) {
		return SecretSpec{}, fmt.Errorf("%w: invalid BuildKit secret id %q", ErrInvalidSecretSpec, id)
	}
	if err := validateVaultKey(key); err != nil {
		return SecretSpec{}, err
	}
	return SecretSpec{ID: id, VaultKey: key}, nil
}

func validateVaultKey(key string) error {
	if key == "" || len(key) > 256 || strings.Contains(key, "..") {
		return fmt.Errorf("%w: vault key invalid or out of bounds", ErrInvalidSecretSpec)
	}
	for _, r := range key {
		if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.In(r, unicode.Cf) {
			return fmt.Errorf("%w: vault key contains control, whitespace, or format character", ErrInvalidSecretSpec)
		}
	}
	return nil
}

// ValidateSpecs ensures all SecretSpecs are well-formed, bounded, and unique by ID.
func ValidateSpecs(specs []SecretSpec) error {
	if len(specs) == 0 {
		return fmt.Errorf("%w: at least one --secret is required", ErrInvalidSecretSpec)
	}
	if len(specs) > maxSecretsPerCall {
		return fmt.Errorf("%w: maximum %d secrets per build", ErrTooManySecrets, maxSecretsPerCall)
	}
	seen := make(map[string]struct{}, len(specs))
	for _, s := range specs {
		if !reValidSecretID.MatchString(s.ID) {
			return fmt.Errorf("%w: invalid BuildKit secret id %q", ErrInvalidSecretSpec, s.ID)
		}
		if err := validateVaultKey(s.VaultKey); err != nil {
			return err
		}
		lowerID := strings.ToLower(s.ID)
		if _, dup := seen[lowerID]; dup {
			return fmt.Errorf("%w: %q", ErrDuplicateSecretID, s.ID)
		}
		seen[lowerID] = struct{}{}
	}
	return nil
}

// ValidateDockerArgs enforces default-deny rules on caller docker build args:
//   - Rejects ALL caller-supplied --secret, --ssh, --builder, and -H/--host flags.
//   - Rejects --build-arg keys matching sensitive segments, secret IDs, or vault leaves,
//     as well as --build-arg values matching high-confidence secret prefixes.
func ValidateDockerArgs(dockerArgs []string, specs []SecretSpec) error {
	blockedNames := buildBlockedArgNames(specs)
	for i := 0; i < len(dockerArgs); i++ {
		tok := dockerArgs[i]
		if err := checkDisallowedFlag(tok); err != nil {
			return err
		}
		if err := checkBuildArgToken(tok, dockerArgs, i, blockedNames); err != nil {
			return err
		}
	}
	return nil
}

func buildBlockedArgNames(specs []SecretSpec) []string {
	out := make([]string, 0, len(specs)*2)
	for _, s := range specs {
		if id := strings.ToLower(strings.TrimSpace(s.ID)); len(id) >= 3 {
			out = append(out, id)
		}
		if leaf := strings.ToLower(path.Base(strings.TrimSpace(s.VaultKey))); len(leaf) >= 3 {
			out = append(out, leaf)
		}
	}
	return out
}

func checkDisallowedFlag(tok string) error {
	for _, prefix := range []string{"--secret", "--ssh", "--builder", "--host", "--config"} {
		if tok == prefix || strings.HasPrefix(tok, prefix+"=") {
			return ErrDisallowedDockerFlag
		}
	}
	if tok == "-H" || (strings.HasPrefix(tok, "-H") && len(tok) > 2) {
		return ErrDisallowedDockerFlag
	}
	return nil
}

func extractBuildArgSpec(tok string, args []string, idx int) (string, bool) {
	if tok == "--build-arg" && idx+1 < len(args) {
		return args[idx+1], true
	}
	if strings.HasPrefix(tok, "--build-arg=") {
		return strings.TrimPrefix(tok, "--build-arg="), true
	}
	return "", false
}

func checkBuildArgToken(tok string, args []string, idx int, blockedNames []string) error {
	argSpec, ok := extractBuildArgSpec(tok, args, idx)
	if !ok {
		return nil
	}
	k, v, _ := strings.Cut(argSpec, "=")
	k = strings.TrimSpace(k)
	if k != "" {
		ku := strings.ToUpper(k)
		if strings.HasPrefix(ku, ReservedEnvPrefix) || strings.HasPrefix(ku, "LOCKSMITH_SECRET_") {
			return fmt.Errorf("%w: reserved Locksmith env var %q in --build-arg", ErrBuildArgSecretSmuggling, k)
		}
		if reSensitiveKey.MatchString(k) {
			return fmt.Errorf("%w: sensitive build-arg %q", ErrBuildArgSecretSmuggling, k)
		}
		lk := strings.ToLower(k)
		for _, blocked := range blockedNames {
			if strings.Contains(lk, blocked) {
				return fmt.Errorf("%w: build-arg %q matches requested secret", ErrBuildArgSecretSmuggling, k)
			}
		}
	}
	if v != "" && reSensitiveValue.MatchString(v) {
		return fmt.Errorf("%w: credential value detected in --build-arg %q", ErrBuildArgSecretSmuggling, k)
	}
	return nil
}

func lookupEnvValues(env []string, key string) []string {
	var vals []string
	for _, entry := range env {
		ek, ev, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(ek, key) && ev != "" {
			vals = append(vals, ev)
		}
	}
	return vals
}

func valueMatchesSecrets(val string, secretBufs [][]byte) bool {
	if reSensitiveValue.MatchString(val) {
		return true
	}
	if len(val) < 6 {
		return false
	}
	vb := []byte(val)
	defer clear(vb)
	for _, sec := range secretBufs {
		if len(sec) >= 6 && bytes.Contains(vb, sec) {
			return true
		}
	}
	return false
}

func checkBuildArgsAgainstFetchedSecrets(dockerArgs []string, baseEnv []string, secretBufs [][]byte) error {
	for i := 0; i < len(dockerArgs); i++ {
		argSpec, ok := extractBuildArgSpec(dockerArgs[i], dockerArgs, i)
		if !ok {
			continue
		}
		k, v, hasVal := strings.Cut(argSpec, "=")
		if hasVal {
			if valueMatchesSecrets(v, secretBufs) {
				return fmt.Errorf("%w: leased secret value detected in --build-arg", ErrBuildArgSecretSmuggling)
			}
			continue
		}
		for _, envVal := range lookupEnvValues(baseEnv, strings.TrimSpace(k)) {
			if valueMatchesSecrets(envVal, secretBufs) {
				return fmt.Errorf("%w: valueless --build-arg %q resolves to secret env value", ErrBuildArgSecretSmuggling, strings.TrimSpace(k))
			}
		}
	}
	return nil
}

func isLocalDockerHost(v string) bool {
	lv := strings.ToLower(strings.TrimSpace(v))
	if lv == "" || strings.HasPrefix(lv, "unix://") {
		return true
	}
	if strings.HasPrefix(lv, "npipe:////./pipe/") && !strings.Contains(lv, "..") {
		return true
	}
	return false
}

func validateLocalDaemonEnv(env []string, allowRemote bool) error {
	if allowRemote {
		return nil
	}
	for _, entry := range env {
		k, v, _ := strings.Cut(entry, "=")
		ku := strings.ToUpper(k)
		if ku == "DOCKER_HOST" && !isLocalDockerHost(v) {
			return fmt.Errorf("%w: DOCKER_HOST=%q", ErrRemoteDockerHost, v)
		}
		if (ku == "DOCKER_CONFIG" || ku == "BUILDX_CONFIG") && strings.TrimSpace(v) != "" {
			return fmt.Errorf("%w: %s override rejected unless --allow-remote-daemon is set", ErrRemoteDockerHost, ku)
		}
	}
	return nil
}

// Run executes `docker build` (or `docker buildx build`) with `DOCKER_BUILDKIT=1`
// and ephemeral `--secret id=<id>,env=LOCKSMITH_BK_<N>` bindings.
// Mutable secret byte slices are zeroized immediately after cmd.Start() (and on any error).
func Run(ctx context.Context, opts Options) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Fetcher == nil {
		return 1, errors.New("buildkit: secret fetcher is required")
	}
	if err := ValidateSpecs(opts.Secrets); err != nil {
		return 2, err
	}
	if err := ValidateDockerArgs(opts.DockerArgs, opts.Secrets); err != nil {
		return 2, err
	}

	baseEnv := opts.BaseEnv
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	if err := validateLocalDaemonEnv(baseEnv, opts.AllowRemoteDaemon); err != nil {
		return 2, err
	}

	dockerBin, err := resolveDockerBinary(opts.DockerBin)
	if err != nil {
		return 127, err
	}

	secretBufs, code, err := fetchAllSecrets(opts.Secrets, opts.Fetcher)
	defer func() { zeroizeAll(secretBufs) }()
	if err != nil {
		return code, err
	}
	if err := checkBuildArgsAgainstFetchedSecrets(opts.DockerArgs, baseEnv, secretBufs); err != nil {
		return 2, err
	}

	argv := buildDockerArgv(opts.UseBuildx, opts.Secrets, opts.DockerArgs)
	childEnv := buildChildEnv(baseEnv, secretBufs, opts.AllowRemoteDaemon)
	defer clear(childEnv)

	return startAndWaitDocker(ctx, opts, dockerBin, argv, childEnv, secretBufs)
}

func fetchAllSecrets(specs []SecretSpec, fetcher SecretFetcher) ([][]byte, int, error) {
	bufs := make([][]byte, 0, len(specs))
	for _, spec := range specs {
		raw, err := fetcher(spec.VaultKey)
		if err != nil {
			slice.ExplicitBzero(raw)
			zeroizeAll(bufs)
			return nil, 1, fmt.Errorf("buildkit: failed to fetch secret %q: %w", spec.VaultKey, err)
		}
		if raw == nil {
			zeroizeAll(bufs)
			return nil, 82, fmt.Errorf("%w: %q", ErrSecretNotFoundOrUncached, spec.VaultKey)
		}
		if len(raw) == 0 {
			zeroizeAll(bufs)
			return nil, 2, fmt.Errorf("%w: secret %q is empty", ErrInvalidSecretSpec, spec.VaultKey)
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			slice.ExplicitBzero(raw)
			zeroizeAll(bufs)
			return nil, 2, fmt.Errorf("%w: %q", ErrSecretContainsNUL, spec.VaultKey)
		}
		bufs = append(bufs, raw)
	}
	return bufs, 0, nil
}

func terminateDockerProcess(p *os.Process, sig os.Signal) error {
	if p == nil {
		return nil
	}
	if runtime.GOOS == "windows" {
		return p.Kill()
	}
	if err := p.Signal(sig); err != nil {
		return p.Kill()
	}
	return nil
}

func startAndWaitDocker(ctx context.Context, opts Options, dockerBin string, argv, childEnv []string, secretBufs [][]byte) (int, error) {
	cmdFactory := opts.CommandContext
	if cmdFactory == nil {
		cmdFactory = exec.CommandContext
	}
	cmd := cmdFactory(ctx, dockerBin, argv...)
	cmd.Env = childEnv
	cmd.Stdin = opts.Stdin
	cmd.Stdout = opts.Stdout
	cmd.Stderr = opts.Stderr
	cmd.WaitDelay = 5 * time.Second
	cmd.Cancel = func() error { return terminateDockerProcess(cmd.Process, syscall.SIGTERM) }

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	if err := cmd.Start(); err != nil {
		return 1, err
	}

	// Scrub mutable secret buffers and clear cmd.Env immediately after fork/exec!
	zeroizeAll(secretBufs)
	clear(childEnv)
	cmd.Env = nil

	doneCh := make(chan struct{})
	exitedCh := make(chan struct{})
	go func() {
		defer close(exitedCh)
		for {
			select {
			case <-doneCh:
				return
			case sig := <-sigCh:
				if sigErr := terminateDockerProcess(cmd.Process, sig); sigErr != nil && !errors.Is(sigErr, os.ErrProcessDone) {
					slog.Warn("failed to forward signal to docker process", "signal", sig.String(), "error", sigErr)
				}
			}
		}
	}()

	waitErr := cmd.Wait()
	signal.Stop(sigCh)
	close(doneCh)
	<-exitedCh

	if waitErr == nil {
		return 0, nil
	}
	if exitErr, ok := errors.AsType[*exec.ExitError](waitErr); ok {
		return exitErr.ExitCode(), nil
	}
	return 1, waitErr
}

func resolveDockerBinary(explicit string) (string, error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed, nil
	}
	p, err := exec.LookPath("docker")
	if err != nil {
		return "", ErrDockerNotFound
	}
	return p, nil
}

func buildDockerArgv(useBuildx bool, specs []SecretSpec, dockerArgs []string) []string {
	var argv []string
	if useBuildx {
		argv = append(argv, "buildx", "build")
	} else {
		argv = append(argv, "build")
	}
	for i, s := range specs {
		envVar := ReservedEnvPrefix + strconv.Itoa(i)
		argv = append(argv, "--secret", fmt.Sprintf("id=%s,env=%s", s.ID, envVar))
	}
	if len(dockerArgs) == 0 {
		argv = append(argv, ".")
	} else {
		argv = append(argv, dockerArgs...)
	}
	return argv
}

func shouldStripChildEnvKey(ku, val string, allowRemote bool) bool {
	if ku == "DOCKER_BUILDKIT" || strings.HasPrefix(ku, ReservedEnvPrefix) ||
		strings.HasPrefix(ku, "LOCKSMITH_SECRET_") || strings.HasPrefix(val, "locksmith://") {
		return true
	}
	if !allowRemote && (ku == "BUILDX_BUILDER" || ku == "DOCKER_CONTEXT" || ku == "DOCKER_CONFIG" || ku == "BUILDX_CONFIG") {
		return true
	}
	return false
}

func buildChildEnv(baseEnv []string, secretBufs [][]byte, allowRemote bool) []string {
	out := make([]string, 0, len(baseEnv)+len(secretBufs)+3)
	hasDockerHost := false
	for _, entry := range baseEnv {
		k, v, _ := strings.Cut(entry, "=")
		ku := strings.ToUpper(k)
		if shouldStripChildEnvKey(ku, v, allowRemote) {
			continue
		}
		if ku == "DOCKER_HOST" && strings.TrimSpace(v) != "" {
			hasDockerHost = true
		}
		out = append(out, entry)
	}
	out = append(out, "DOCKER_BUILDKIT=1")
	if !allowRemote {
		out = append(out, "BUILDX_BUILDER=default")
		if !hasDockerHost {
			out = append(out, "DOCKER_CONTEXT=default")
		}
	}
	for i, buf := range secretBufs {
		out = append(out, ReservedEnvPrefix+strconv.Itoa(i)+"="+string(buf))
	}
	return out
}

func zeroizeAll(bufs [][]byte) {
	for i, b := range bufs {
		slice.ExplicitBzero(b)
		bufs[i] = nil
	}
	clear(bufs)
}
