package cmd

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const defaultAddTTL = 30 * 24 * time.Hour

type addOptions struct {
	secretType       string
	ownerApplication string
	sourceURL        string
	addGit           bool
	expiresIn        string
}

func newAddCmd(app *App) *cobra.Command {
	opts := &addOptions{}
	cmd := &cobra.Command{
		Use:     "add <key> <secret>",
		GroupID: GroupCoreSecrets,
		Short:   "[Human-Interactive] Store a secret in the biometric vault",
		Long:    "Store a secret.\n\nIf key/secret args are omitted, locksmith prompts interactively. During interactive add,\noptional rotation metadata is also prompted:\n- secret type: password | api_key | oauth_token | token\n- owner app: provider/application identifier (for example: github, gitlab)\n- source URL: rotation endpoint URL\n\nAll metadata fields are optional and may be left blank.",
		Example: "  locksmith add my/key my-secret\n  locksmith add my/key my-secret --type oauth_token --owner-app github --source-url https://api.github.com\n  locksmith add\n  locksmith add github.com myuser --git",
		Args:    cobra.MaximumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAddCmd(app, opts, cmd, args)
		},
	}
	cmd.Flags().StringVar(&opts.secretType, "type", "", "Optional secret type for rotator selection: password|api_key|oauth_token|token")
	cmd.Flags().StringVar(&opts.ownerApplication, "owner-app", "", "Optional owner application/provider identifier (for example: github, gitlab)")
	cmd.Flags().StringVar(&opts.sourceURL, "source-url", "", "Optional source endpoint URL used by rotator selection")
	cmd.Flags().BoolVar(&opts.addGit, "git", false, "Store a Git credential (format: add <host> <username> --git)")
	cmd.Flags().StringVar(&opts.expiresIn, "expires-in", "", "Expiration duration (e.g., 30d, 1y, 90d). Defaults to 30 days if not specified.")
	return cmd
}

func promptTrimmedLine(reader *bufio.Reader, cmd *cobra.Command, prompt, errLabel string) (string, error) {
	_, _ = fmt.Fprint(cmd.OutOrStdout(), prompt)
	input, err := reader.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("error reading %s: %w", errLabel, err)
	}
	return strings.TrimSpace(input), nil
}

func promptSecretInput(reader *bufio.Reader, cmd *cobra.Command, prompt, errLabel string, newlineAfterTerm bool) ([]byte, error) {
	_, _ = fmt.Fprint(cmd.OutOrStdout(), prompt)
	if term.IsTerminal(int(os.Stdin.Fd())) {
		secretInput, err := term.ReadPassword(int(os.Stdin.Fd()))
		if err != nil {
			return nil, fmt.Errorf("error reading %s: %w", errLabel, err)
		}
		if newlineAfterTerm {
			_, _ = fmt.Fprintln(cmd.OutOrStdout())
		}
		return secretInput, nil
	}
	input, err := reader.ReadString('\n')
	if err != nil {
		return nil, fmt.Errorf("error reading %s: %w", errLabel, err)
	}
	return []byte(strings.TrimRight(input, "\r\n")), nil
}

func promptAddMetadata(reader *bufio.Reader, cmd *cobra.Command, opts *addOptions) (secretTypeVal, ownerAppVal, sourceURLVal string, err error) {
	secretTypeVal = opts.secretType
	ownerAppVal = opts.ownerApplication
	sourceURLVal = opts.sourceURL
	if secretTypeVal == "" {
		secretTypeVal, err = promptTrimmedLine(reader, cmd, "Secret type (optional: password|api_key|oauth_token|token): ", "secret type")
		if err != nil {
			return "", "", "", err
		}
	}
	if ownerAppVal == "" {
		ownerAppVal, err = promptTrimmedLine(reader, cmd, "Owner app (optional, example: github): ", "owner app")
		if err != nil {
			return "", "", "", err
		}
	}
	if sourceURLVal == "" {
		sourceURLVal, err = promptTrimmedLine(reader, cmd, "Source URL (optional): ", "source URL")
		if err != nil {
			return "", "", "", err
		}
	}
	return secretTypeVal, ownerAppVal, sourceURLVal, nil
}

func resolveAddExpiry(raw string) (time.Time, error) {
	if raw == "" {
		return time.Now().Add(defaultAddTTL), nil
	}
	duration, err := locksmith.ParseDuration(raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid --expires-in value: %w", err)
	}
	return time.Now().Add(duration), nil
}

func runAddCmd(app *App, opts *addOptions, cmd *cobra.Command, args []string) error {
	if opts.addGit {
		return runAddGit(app, opts, cmd, args)
	}

	var key string
	var secretBytes []byte
	promptMode := false

	if len(args) > 0 {
		key = args[0]
	}
	if len(args) > 1 {
		secretBytes = []byte(args[1])
	}

	reader := bufio.NewReader(cmd.InOrStdin())
	var err error
	if key == "" {
		promptMode = true
		key, err = promptTrimmedLine(reader, cmd, "Key: ", "key")
		if err != nil {
			return err
		}
	}

	if len(secretBytes) == 0 {
		promptMode = true
		secretBytes, err = promptSecretInput(reader, cmd, "Secret: ", "secret", false)
		if err != nil {
			return err
		}
	}
	defer slice.ExplicitBzero(secretBytes)

	secretTypeVal, ownerAppVal, sourceURLVal := opts.secretType, opts.ownerApplication, opts.sourceURL
	if promptMode {
		secretTypeVal, ownerAppVal, sourceURLVal, err = promptAddMetadata(reader, cmd, opts)
		if err != nil {
			return err
		}
	}

	if key == "" {
		return fmt.Errorf("key cannot be empty")
	}
	if len(secretBytes) == 0 {
		return fmt.Errorf("secret cannot be empty")
	}

	expiresAt, err := resolveAddExpiry(opts.expiresIn)
	if err != nil {
		return err
	}
	typedSecretType := locksmith.ParseSecretType(secretTypeVal)
	if err := app.Locksmith.SetWithContext(
		key,
		secretBytes,
		expiresAt,
		app.BiometricReqs,
		typedSecretType,
		ownerAppVal,
		sourceURLVal,
		nil,
	); err != nil {
		return fmt.Errorf("error saving secret: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Successfully saved secret '%s' (expires at %v)\n", key, expiresAt.Format(time.RFC822))
	return nil
}

func resolveGitTarget(reader *bufio.Reader, cmd *cobra.Command, args []string) (host, username string, err error) {
	if len(args) > 0 {
		host = args[0]
	}
	if len(args) > 1 {
		username = args[1]
	}
	if host == "" {
		host, err = promptTrimmedLine(reader, cmd, "Git host (e.g. github.com): ", "git host")
		if err != nil {
			return "", "", err
		}
	}
	if host == "" {
		return "", "", fmt.Errorf("git host cannot be empty")
	}
	if err := validateCredentialComponent("host", host, false); err != nil {
		return "", "", err
	}
	if len(args) < 2 {
		username, err = promptTrimmedLine(reader, cmd, "Git username (optional): ", "git username")
		if err != nil {
			return "", "", err
		}
	}
	if err := validateCredentialComponent("username", username, true); err != nil {
		return "", "", err
	}
	return host, username, nil
}

func runAddGit(app *App, opts *addOptions, cmd *cobra.Command, args []string) error {
	reader := bufio.NewReader(cmd.InOrStdin())
	host, username, err := resolveGitTarget(reader, cmd, args)
	if err != nil {
		return err
	}

	secretBytes, err := promptSecretInput(reader, cmd, "Password/Token: ", "password/token", true)
	if err != nil {
		return err
	}
	defer slice.ExplicitBzero(secretBytes)
	if len(secretBytes) == 0 {
		return fmt.Errorf("password/token cannot be empty")
	}
	if err := validateCredentialOutputLine("password", string(secretBytes)); err != nil {
		return err
	}

	key := fmt.Sprintf("git/%s", host)
	metadata := map[string]string{"protocol": "https", "host": host}
	if username != "" {
		key = fmt.Sprintf("git/%s/%s", host, username)
		metadata["username"] = username
	}

	expiresAt, err := resolveAddExpiry(opts.expiresIn)
	if err != nil {
		return err
	}

	if err := app.Locksmith.SetWithContext(
		key,
		secretBytes,
		expiresAt,
		app.BiometricReqs,
		locksmith.SecretTypePassword,
		"git",
		fmt.Sprintf("https://%s", host),
		metadata,
	); err != nil {
		return fmt.Errorf("error saving git secret: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Successfully saved git credential '%s' (expires at %v)\n", key, expiresAt.Format(time.RFC822))
	return nil
}
