package cmd

import (
	"errors"
	"fmt"

	"github.com/bonjoski/locksmith/v2/pkg/buildkit"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

var (
	dockerBuildSecrets     []string
	dockerBuildUseBuildx   bool
	dockerBuildAllowRemote bool
)

var dockerBuildCmd = &cobra.Command{
	Use:     "docker-build --secret <id>=<vault-key> [--secret ...] [--buildx] [--allow-remote-daemon] -- [docker build args...]",
	GroupID: GroupExecution,
	Short:   "[Human-Interactive] Run Docker BuildKit with ephemeral --mount=type=secret injection (zero disk residue)",
	Long: `Execute 'DOCKER_BUILDKIT=1 docker build' with secrets leased from Locksmith's
amortized biometric session and exposed exclusively via BuildKit ephemeral
'--secret id=<id>,env=LOCKSMITH_BK_<N>' mounts.

Zero plaintext .env files or temporary secret files are written to disk, caller
--secret/--ssh/--builder/-H flags are denied by default, and --build-arg secret
smuggling is rejected fail-closed.

Example:
  locksmith docker-build --secret aws_key=aws/prod/secret_access_key -- -t myapp:v1 .`,
	PreRun: func(cmd *cobra.Command, args []string) {
		if ls != nil && ls.Options.AuditIdentity == "" {
			ls.Options.AuditIdentity = "cli:docker-build"
		}
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		defer resetDockerBuildFlags(cmd)
		return executeDockerBuildCmd(cmd, args)
	},
}

func resetDockerBuildFlags(cmd *cobra.Command) {
	dockerBuildSecrets = nil
	dockerBuildUseBuildx = false
	dockerBuildAllowRemote = false
	if cmd != nil {
		if f := cmd.Flags().Lookup("secret"); f != nil {
			f.Changed = false
		}
		if f := cmd.Flags().Lookup("buildx"); f != nil {
			f.Changed = false
		}
		if f := cmd.Flags().Lookup("allow-remote-daemon"); f != nil {
			f.Changed = false
		}
	}
}

func mapBuildKitError(err error, exitCode int) error {
	if errors.Is(err, buildkit.ErrInvalidSecretSpec) ||
		errors.Is(err, buildkit.ErrDuplicateSecretID) ||
		errors.Is(err, buildkit.ErrBuildArgSecretSmuggling) ||
		errors.Is(err, buildkit.ErrDisallowedDockerFlag) ||
		errors.Is(err, buildkit.ErrRemoteDockerHost) ||
		errors.Is(err, buildkit.ErrTooManySecrets) ||
		errors.Is(err, buildkit.ErrSecretContainsNUL) {
		return &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "ERR_DOCKER_BUILD_INVALID_ARGS",
			Summary:        err.Error(),
			RemediationCmd: "locksmith docker-build --secret <id>=<vault-key> -- -t <image> .",
			WhyOneLiner:    "BuildKit secret mounts reject option injection, --build-arg credential smuggling, and untrusted remote daemons.",
			ExitCode:       2,
		}
	}
	if errors.Is(err, buildkit.ErrDockerNotFound) {
		return &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "ERR_DOCKER_NOT_FOUND",
			Summary:        err.Error(),
			RemediationCmd: "Install Docker Desktop / Colima / OrbStack and ensure `docker` is on PATH.",
			WhyOneLiner:    "locksmith docker-build delegates container builds strictly to the local docker binary on PATH.",
			ExitCode:       127,
		}
	}
	if nonInteractive && (errors.Is(err, buildkit.ErrSecretNotFoundOrUncached) || exitCode == 82) {
		return &ux.FixForwardError{
			Tool:           "locksmith",
			Code:           "ERR_BIOMETRIC_INTERACTION_REQUIRED",
			Summary:        fmt.Sprintf("Secret unavailable in non-interactive mode: %v", err),
			RemediationCmd: "locksmith step-up",
			WhyOneLiner:    biometricNonInteractiveWhy,
			ExitCode:       82,
		}
	}
	return err
}

func executeDockerBuildCmd(cmd *cobra.Command, args []string) error {
	if ls == nil {
		return fmt.Errorf("locksmith vault is not initialized")
	}

	specs := make([]buildkit.SecretSpec, 0, len(dockerBuildSecrets))
	for _, raw := range dockerBuildSecrets {
		spec, err := buildkit.ParseSecretSpec(raw)
		if err != nil {
			return mapBuildKitError(err, 2)
		}
		specs = append(specs, spec)
	}

	opts := ls.Options
	if opts.AuditIdentity == "" {
		opts.AuditIdentity = "cli:docker-build"
	}

	exitCode, err := buildkit.Run(cmd.Context(), buildkit.Options{
		UseBuildx:         dockerBuildUseBuildx,
		AllowRemoteDaemon: dockerBuildAllowRemote,
		Secrets:           specs,
		DockerArgs:        args,
		Stdin:             cmd.InOrStdin(),
		Stdout:            cmd.OutOrStdout(),
		Stderr:            cmd.ErrOrStderr(),
		Fetcher: func(vaultKey string) ([]byte, error) {
			return ls.GetWithOptions(vaultKey, opts)
		},
	})
	if err != nil {
		return mapBuildKitError(err, exitCode)
	}
	if exitCode != 0 {
		exitFunc(exitCode)
	}
	return nil
}

func init() {
	rootCmd.AddCommand(dockerBuildCmd)
	dockerBuildCmd.Flags().StringArrayVar(&dockerBuildSecrets, "secret", nil, "BuildKit secret mapping <id>=<vault-key> (repeatable)")
	dockerBuildCmd.Flags().BoolVar(&dockerBuildUseBuildx, "buildx", false, "Invoke 'docker buildx build' instead of 'docker build'")
	dockerBuildCmd.Flags().BoolVar(&dockerBuildAllowRemote, "allow-remote-daemon", false, "Explicitly permit non-local DOCKER_HOST endpoints")
}
