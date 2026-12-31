package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/bonjoski/locksmith/v2/pkg/buildkit"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

type dockerBuildOptions struct {
	secrets     []string
	useBuildx   bool
	allowRemote bool
}

func newDockerBuildCmd(app *App) *cobra.Command {
	opts := &dockerBuildOptions{}
	cmd := &cobra.Command{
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
			if app.Locksmith != nil && app.Locksmith.Options.AuditIdentity == "" {
				app.Locksmith.Options.AuditIdentity = "cli:docker-build"
			}
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return executeDockerBuildCmd(app, opts, cmd, args)
		},
	}
	cmd.Flags().StringArrayVar(&opts.secrets, "secret", nil, "BuildKit secret mapping <id>=<vault-key> (repeatable)")
	cmd.Flags().BoolVar(&opts.useBuildx, "buildx", false, "Invoke 'docker buildx build' instead of 'docker build'")
	cmd.Flags().BoolVar(&opts.allowRemote, "allow-remote-daemon", false, "Explicitly permit non-local DOCKER_HOST endpoints")
	return cmd
}

func mapBuildKitError(app *App, err error, exitCode int) error {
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
	if app.NonInteractive && (errors.Is(err, buildkit.ErrSecretNotFoundOrUncached) || exitCode == 82) {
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

func executeDockerBuildCmd(app *App, opts *dockerBuildOptions, cmd *cobra.Command, args []string) error {
	if app.Locksmith == nil {
		return fmt.Errorf("locksmith vault is not initialized")
	}

	specs := make([]buildkit.SecretSpec, 0, len(opts.secrets))
	for _, raw := range opts.secrets {
		spec, err := buildkit.ParseSecretSpec(raw)
		if err != nil {
			return mapBuildKitError(app, err, 2)
		}
		specs = append(specs, spec)
	}

	lsOpts := app.Locksmith.Options
	if lsOpts.AuditIdentity == "" {
		lsOpts.AuditIdentity = "cli:docker-build"
	}

	exitCode, err := buildkit.Run(cmd.Context(), buildkit.Options{
		UseBuildx:         opts.useBuildx,
		AllowRemoteDaemon: opts.allowRemote,
		Secrets:           specs,
		DockerArgs:        args,
		Stdin:             cmd.InOrStdin(),
		Stdout:            cmd.OutOrStdout(),
		Stderr:            cmd.ErrOrStderr(),
		Fetcher: func(vaultKey string) ([]byte, error) {
			return app.Locksmith.GetWithOptions(vaultKey, lsOpts)
		},
	})
	if err != nil {
		return mapBuildKitError(app, err, exitCode)
	}
	if exitCode != 0 {
		exit := app.ExitFunc
		if exit == nil {
			exit = os.Exit
		}
		exit(exitCode)
	}
	return nil
}
