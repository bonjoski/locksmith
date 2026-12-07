package buildkit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/locksmith/v2/pkg/slice"
)

func TestAdversarialParseSecretSpecRejectsOptionInjection(t *testing.T) {
	badSpecs := []string{
		"",
		"   ",
		"foo,src=/etc/passwd=aws/key",
		"../escape=aws/key",
		"id with space=aws/key",
		"valid_id=../traversal",
		"valid_id=aws/key\ninjected",
		"valid_id=aws/key\x1b[31m",
		"-leadingdash=aws/key",
	}
	for _, raw := range badSpecs {
		if _, err := ParseSecretSpec(raw); !errors.Is(err, ErrInvalidSecretSpec) {
			t.Errorf("ParseSecretSpec(%q) = %v, want ErrInvalidSecretSpec", raw, err)
		}
	}

	spec, err := ParseSecretSpec("npm_token=ci/npm/token")
	if err != nil {
		t.Fatalf("ParseSecretSpec valid failed: %v", err)
	}
	if spec.ID != "npm_token" || spec.VaultKey != "ci/npm/token" {
		t.Fatalf("unexpected spec: %+v", spec)
	}
}

func TestAdversarialDefaultDenySecretFlagsAndBroadBuildArgSmuggling(t *testing.T) {
	specs := []SecretSpec{{ID: "npm_token", VaultKey: "ci/npm/prod_key"}}

	disallowedFlagSets := [][]string{
		{"--secret", "id=stolen,src=/proc/self/environ", "."},
		{"--secret=id=foo,src=/etc/passwd", "."},
		{"--secret", "type=env,id=AWS_SECRET_ACCESS_KEY", "."},
		{"--secret", "id=stolen,env=LOCKSMITH_BK_0", "."},
		{"--ssh", "default", "."},
		{"--builder", "remote-evil", "."},
		{"-H", "tcp://evil.example:2375", "."},
		{"--host=tcp://evil.example:2375", "."},
	}
	for _, args := range disallowedFlagSets {
		err := ValidateDockerArgs(args, specs)
		if !errors.Is(err, ErrDisallowedDockerFlag) {
			t.Errorf("ValidateDockerArgs(%v) = %v, want ErrDisallowedDockerFlag", args, err)
		}
	}

	smugglingBuildArgs := [][]string{
		{"--build-arg", "AWS_SECRET_ACCESS_KEY_PROD=leak", "."},
		{"--build-arg=PGPASSWORD=secret", "."},
		{"--build-arg", "TOKEN=abc", "."},
		{"--build-arg", "MY_SECRET=x", "."},
		{"--build-arg", "GH_PAT=abc", "."},
		{"--build-arg", "BEARER_AUTH=abc", "."},
		{"--build-arg", "prod_key=abc", "."},
		{"--build-arg", "npm_token=leak", "."},
		{"--build-arg", "BUILD_META=AKIA" + "IOSFODNN7EXAMPLE", "."},
	}
	for _, args := range smugglingBuildArgs {
		err := ValidateDockerArgs(args, specs)
		if !errors.Is(err, ErrBuildArgSecretSmuggling) {
			t.Errorf("ValidateDockerArgs(%v) = %v, want ErrBuildArgSecretSmuggling", args, err)
		}
	}

	if err := ValidateDockerArgs([]string{"-t", "myapp:v1", "--build-arg", "GO_VERSION=1.24", "."}, specs); err != nil {
		t.Fatalf("benign build-arg unexpectedly rejected: %v", err)
	}
}

func TestAdversarialRunPostFetchSecretSmugglingAndNULAndRemoteHost(t *testing.T) {
	secVal := []byte("SyntheticUnprefixedSecretValue42")
	defer slice.ExplicitBzero(secVal)

	// 1. Leased secret smuggled inside benign --build-arg FOO=<leased-secret> -> BLOCKED & zeroized!
	copyBuf := append([]byte(nil), secVal...)
	code, err := Run(context.Background(), Options{
		DockerBin:  "/bin/true",
		Secrets:    []SecretSpec{{ID: "cfg_id", VaultKey: "app/cfg"}},
		DockerArgs: []string{"--build-arg", "FOO=" + string(secVal), "."},
		BaseEnv:    []string{"PATH=" + os.Getenv("PATH")},
		Fetcher: func(string) ([]byte, error) {
			return copyBuf, nil
		},
	})
	if code != 2 || !errors.Is(err, ErrBuildArgSecretSmuggling) {
		t.Fatalf("expected post-fetch smuggling block (code=2), got code=%d err=%v", code, err)
	}
	for i, b := range copyBuf {
		if b != 0 {
			t.Fatalf("copyBuf[%d] not zeroized after smuggling rejection", i)
		}
	}

	// 2. NUL byte in leased secret -> rejected cleanly & zeroized!
	nulBuf := []byte("abc\x00def")
	code, err = Run(context.Background(), Options{
		DockerBin: "/bin/true",
		Secrets:   []SecretSpec{{ID: "cfg_id", VaultKey: "app/cfg"}},
		BaseEnv:   []string{"PATH=" + os.Getenv("PATH")},
		Fetcher:   func(string) ([]byte, error) { return nulBuf, nil },
	})
	if code != 2 || !errors.Is(err, ErrSecretContainsNUL) {
		t.Fatalf("expected ErrSecretContainsNUL (code=2), got code=%d err=%v", code, err)
	}
	for i, b := range nulBuf {
		if b != 0 {
			t.Fatalf("nulBuf[%d] not zeroized after NUL rejection", i)
		}
	}

	// 3. Remote DOCKER_HOST rejected fail-closed by default
	code, err = Run(context.Background(), Options{
		DockerBin: "/bin/true",
		Secrets:   []SecretSpec{{ID: "cfg_id", VaultKey: "app/cfg"}},
		BaseEnv:   []string{"DOCKER_HOST=tcp://remote.example:2376"},
		Fetcher:   func(string) ([]byte, error) { return []byte("val"), nil },
	})
	if code != 2 || !errors.Is(err, ErrRemoteDockerHost) {
		t.Fatalf("expected ErrRemoteDockerHost (code=2), got code=%d err=%v", code, err)
	}

	// 4. Cold cache nil return -> code 82 ErrSecretNotFoundOrUncached
	code, err = Run(context.Background(), Options{
		DockerBin: "/bin/true",
		Secrets:   []SecretSpec{{ID: "cfg_id", VaultKey: "app/cfg"}},
		BaseEnv:   []string{"PATH=" + os.Getenv("PATH")},
		Fetcher:   func(string) ([]byte, error) { return nil, nil },
	})
	if code != 82 || !errors.Is(err, ErrSecretNotFoundOrUncached) {
		t.Fatalf("expected ErrSecretNotFoundOrUncached (code=82), got code=%d err=%v", code, err)
	}
}

func TestAdversarialRunZeroDiskResidueAndImmediateZeroization(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake docker script test")
	}

	workDir := t.TempDir()
	fakeDocker := filepath.Join(workDir, "fake-docker")
	script := "#!/bin/sh\n" +
		`echo "ARGS=$*"` + "\n" +
		`echo "BUILDKIT=$DOCKER_BUILDKIT"` + "\n" +
		`if [ -n "$LOCKSMITH_BK_0" ]; then echo "SECRET_PRESENT=yes"; else echo "SECRET_PRESENT=no"; fi` + "\n" +
		`if [ -n "$LOCKSMITH_BK_STALE" ]; then echo "STALE_PRESENT=yes"; else echo "STALE_PRESENT=no"; fi` + "\n" +
		`echo "BUILDER=$BUILDX_BUILDER"` + "\n" +
		`echo "CONTEXT=$DOCKER_CONTEXT"` + "\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	beforeEntries, _ := os.ReadDir(workDir)
	secretBuf := []byte("test-buildkit-canary-value-0000")
	defer slice.ExplicitBzero(secretBuf)

	var stdout, stderr bytes.Buffer
	code, err := Run(context.Background(), Options{
		DockerBin:  fakeDocker,
		UseBuildx:  true,
		Secrets:    []SecretSpec{{ID: "npm_token", VaultKey: "ci/npm/token"}},
		DockerArgs: []string{"-t", "app:v1", workDir},
		BaseEnv: []string{
			"PATH=" + os.Getenv("PATH"),
			"docker_buildkit=0", // Case-insensitive Windows/POSIX override test
			"LOCKSMITH_BK_STALE=evil",
			"BUILDX_BUILDER=remote-attacker",
		},
		Stdout: &stdout,
		Stderr: &stderr,
		Fetcher: func(vaultKey string) ([]byte, error) {
			if vaultKey != "ci/npm/token" {
				return nil, errors.New("unexpected vault key")
			}
			return secretBuf, nil
		},
	})
	if err != nil || code != 0 {
		t.Fatalf("Run failed: code=%d err=%v stderr=%s", code, err, stderr.String())
	}

	for i, b := range secretBuf {
		if b != 0 {
			t.Fatalf("secretBuf[%d] = %d, expected 0 (buffer not zeroized)", i, b)
		}
	}

	out := stdout.String()
	if !strings.Contains(out, "ARGS=buildx build --secret id=npm_token,env=LOCKSMITH_BK_0 -t app:v1") {
		t.Fatalf("unexpected docker argv: %s", out)
	}
	if !strings.Contains(out, "BUILDKIT=1") || !strings.Contains(out, "SECRET_PRESENT=yes") ||
		!strings.Contains(out, "STALE_PRESENT=no") || !strings.Contains(out, "BUILDER=default") || !strings.Contains(out, "CONTEXT=default") {
		t.Fatalf("unexpected child env verification output: %s", out)
	}

	afterEntries, _ := os.ReadDir(workDir)
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("unexpected files created in workspace: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}
}

func TestAdversarialDuplicateAndTooManySecrets(t *testing.T) {
	if err := ValidateSpecs([]SecretSpec{
		{ID: "aws_key", VaultKey: "aws/a"},
		{ID: "AWS_KEY", VaultKey: "aws/b"},
	}); !errors.Is(err, ErrDuplicateSecretID) {
		t.Fatalf("expected ErrDuplicateSecretID, got %v", err)
	}

	many := make([]SecretSpec, maxSecretsPerCall+1)
	for i := range many {
		many[i] = SecretSpec{ID: "key_" + string(rune('a'+(i%26))) + string(rune('0'+(i/26))), VaultKey: "k"}
	}
	if err := ValidateSpecs(many); !errors.Is(err, ErrTooManySecrets) {
		t.Fatalf("expected ErrTooManySecrets, got %v", err)
	}
}

func FuzzParseSecretSpec(f *testing.F) {
	f.Add("npm_token=ci/npm/token")
	f.Add("foo,src=/etc/passwd=aws/key")
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = ParseSecretSpec(s)
	})
}

func FuzzValidateDockerArgs(f *testing.F) {
	f.Add("--build-arg AWS_SECRET_ACCESS_KEY=abc .")
	f.Add("--secret id=stolen,src=/proc/self/environ .")
	f.Fuzz(func(t *testing.T, s string) {
		_ = ValidateDockerArgs(strings.Fields(s), []SecretSpec{{ID: "npm_token", VaultKey: "ci/npm"}})
	})
}

func TestAdversarialRound2RegressionFixes(t *testing.T) {
	specs := []SecretSpec{{ID: "npm_token", VaultKey: "ci/npm/token"}}

	// 1. --label -- flag-value terminator desync MUST NOT bypass --secret/--builder/--build-arg!
	if err := ValidateDockerArgs([]string{"--label", "--", "--secret", "id=stolen,src=/etc/passwd", "."}, specs); !errors.Is(err, ErrDisallowedDockerFlag) {
		t.Fatalf("expected --label -- --secret to be rejected, got %v", err)
	}
	if err := ValidateDockerArgs([]string{"--label", "--", "--builder", "remote-evil", "."}, specs); !errors.Is(err, ErrDisallowedDockerFlag) {
		t.Fatalf("expected --label -- --builder to be rejected, got %v", err)
	}
	if err := ValidateDockerArgs([]string{"--config", "/tmp/evil", "."}, specs); !errors.Is(err, ErrDisallowedDockerFlag) {
		t.Fatalf("expected --config to be rejected, got %v", err)
	}
	if err := checkBuildArgsAgainstFetchedSecrets(
		[]string{"--label", "--", "--build-arg", "X=SuperSecretValue12345", "."},
		nil,
		[][]byte{[]byte("SuperSecretValue12345")},
	); !errors.Is(err, ErrBuildArgSecretSmuggling) {
		t.Fatalf("expected --label -- --build-arg leased secret to be rejected, got %v", err)
	}

	// 2. Valueless --build-arg LOCKSMITH_BK_0 & ambient secret env lookup MUST be rejected!
	if err := ValidateDockerArgs([]string{"--build-arg", "LOCKSMITH_BK_0", "."}, specs); !errors.Is(err, ErrBuildArgSecretSmuggling) {
		t.Fatalf("expected valueless --build-arg LOCKSMITH_BK_0 to be rejected, got %v", err)
	}
	if err := checkBuildArgsAgainstFetchedSecrets(
		[]string{"--build-arg", "FOO", "."},
		[]string{"FOO=SuperSecretValue12345"},
		[][]byte{[]byte("SuperSecretValue12345")},
	); !errors.Is(err, ErrBuildArgSecretSmuggling) {
		t.Fatalf("expected valueless --build-arg FOO resolving to leased secret to be rejected, got %v", err)
	}
	if err := checkBuildArgsAgainstFetchedSecrets(
		[]string{"--build-arg", "BAR", "."},
		[]string{"BAR=AKIAIOSFODNN7EXAMPLE"},
		[][]byte{[]byte("unrelated-secret")},
	); !errors.Is(err, ErrBuildArgSecretSmuggling) {
		t.Fatalf("expected valueless --build-arg BAR resolving to AKIA key to be rejected, got %v", err)
	}

	// 3. DOCKER_CONFIG / BUILDX_CONFIG and remote Windows SMB npipe rejected unless AllowRemoteDaemon.
	for _, envEntry := range []string{
		"DOCKER_CONFIG=/tmp/evil-dcfg",
		"BUILDX_CONFIG=/tmp/evil-bx",
		"DOCKER_HOST=npipe:////attacker.example/pipe/docker_engine",
		"DOCKER_HOST=npipe:////./pipe/../evil",
	} {
		if err := validateLocalDaemonEnv([]string{envEntry}, false); !errors.Is(err, ErrRemoteDockerHost) {
			t.Fatalf("expected %q to fail closed, got %v", envEntry, err)
		}
	}
	if err := validateLocalDaemonEnv([]string{"DOCKER_HOST=npipe:////./pipe/docker_engine"}, false); err != nil {
		t.Fatalf("expected local Windows npipe to be allowed, got %v", err)
	}

	// 4. AllowRemoteDaemon=true preserves caller DOCKER_CONTEXT & BUILDX_BUILDER.
	remoteEnv := buildChildEnv([]string{"DOCKER_CONTEXT=remote-prod", "BUILDX_BUILDER=cloud-b"}, [][]byte{[]byte("sec")}, true)
	joined := strings.Join(remoteEnv, "\n")
	if !strings.Contains(joined, "DOCKER_CONTEXT=remote-prod") || !strings.Contains(joined, "BUILDX_BUILDER=cloud-b") {
		t.Fatalf("expected AllowRemoteDaemon=true to preserve context/builder, got %s", joined)
	}

	// 5. BiDi override rune in vault key rejected.
	if _, err := ParseSecretSpec("npm_token=ci/npm/\u202etoken"); !errors.Is(err, ErrInvalidSecretSpec) {
		t.Fatalf("expected BiDi rune in vault key to be rejected, got %v", err)
	}
}
