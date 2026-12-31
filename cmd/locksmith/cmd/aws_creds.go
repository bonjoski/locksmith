package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

// AWSCredentialProcessResponse implements the AWS CLI credential_process JSON contract (Version 1).
type AWSCredentialProcessResponse struct {
	Version         int    `json:"Version"`
	AccessKeyId     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken,omitempty"`
	Expiration      string `json:"Expiration,omitempty"`
}

func newAWSCredsCmd(app *App) *cobra.Command {
	var ttlSeconds int
	cmd := &cobra.Command{
		Use:     "aws-creds <profile>",
		GroupID: GroupPlugins,
		Short:   "[Plugin: Raw-Stdout] Emit AWS CLI credential_process JSON backed by Locksmith",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			profile := strings.TrimSpace(args[0])
			if profile == "" || strings.ContainsAny(profile, "/\\\x00 \t\r\n") || strings.Contains(profile, "..") {
				return fmt.Errorf("invalid AWS profile name %q", args[0])
			}

			resp, err := resolveAWSCredsForProfile(app.Locksmith, profile, time.Duration(ttlSeconds)*time.Second)
			if err != nil {
				if app.NonInteractive {
					return &ux.FixForwardError{
						Tool:           "locksmith",
						Code:           "ERR_BIOMETRIC_INTERACTION_REQUIRED",
						Summary:        fmt.Sprintf("AWS profile %q credentials unavailable in non-interactive mode: %v", profile, err),
						RemediationCmd: "locksmith step-up",
						WhyOneLiner:    biometricNonInteractiveWhy,
						ExitCode:       82,
					}
				}
				return err
			}

			enc := json.NewEncoder(cmd.OutOrStdout())
			enc.SetEscapeHTML(false)
			return enc.Encode(resp) // #nosec G117 -- AWS CLI credential_process JSON stdout contract
		},
	}
	cmd.Flags().IntVar(&ttlSeconds, "ttl", 300, "Advertised credential expiration window in seconds")
	return cmd
}

func tryResolveAWSCredsJSON(ls *locksmith.Locksmith, profile string, ttl time.Duration, opts locksmith.Options) *AWSCredentialProcessResponse {
	blob, err := ls.GetWithOptions("aws/"+profile, opts)
	if err != nil || len(blob) == 0 {
		return nil
	}
	defer slice.ExplicitBzero(blob)

	var parsed AWSCredentialProcessResponse
	if json.Unmarshal(blob, &parsed) != nil || parsed.AccessKeyId == "" || parsed.SecretAccessKey == "" {
		return nil
	}
	parsed.Version = 1
	if parsed.Expiration == "" {
		parsed.Expiration = time.Now().UTC().Add(ttl).Format(time.RFC3339)
	}
	return &parsed
}

func resolveAWSCredsForProfile(ls *locksmith.Locksmith, profile string, ttl time.Duration) (*AWSCredentialProcessResponse, error) {
	if ls == nil {
		return nil, fmt.Errorf("locksmith vault is not initialized")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	opts := ls.Options
	if opts.AuditIdentity == "" {
		opts.AuditIdentity = "aws:credential_process:" + profile
	}

	// Option 1: Single JSON secret stored at aws/<profile>
	if parsed := tryResolveAWSCredsJSON(ls, profile, ttl, opts); parsed != nil {
		return parsed, nil
	}

	// Option 2: Split keys aws/<profile>/access_key_id, aws/<profile>/secret_access_key, optional session_token
	akBytes, err := ls.GetWithOptions("aws/"+profile+"/access_key_id", opts)
	if err != nil || len(akBytes) == 0 {
		return nil, fmt.Errorf("AWS access key 'aws/%s/access_key_id' not found in Locksmith vault", profile)
	}
	defer slice.ExplicitBzero(akBytes)

	skBytes, err := ls.GetWithOptions("aws/"+profile+"/secret_access_key", opts)
	if err != nil || len(skBytes) == 0 {
		return nil, fmt.Errorf("AWS secret key 'aws/%s/secret_access_key' not found in Locksmith vault", profile)
	}
	defer slice.ExplicitBzero(skBytes)

	resp := &AWSCredentialProcessResponse{
		Version:         1,
		AccessKeyId:     strings.TrimSpace(string(akBytes)),
		SecretAccessKey: strings.TrimSpace(string(skBytes)),
		Expiration:      time.Now().UTC().Add(ttl).Format(time.RFC3339),
	}

	if stBytes, stErr := ls.GetWithOptions("aws/"+profile+"/session_token", opts); stErr == nil && len(stBytes) > 0 {
		resp.SessionToken = strings.TrimSpace(string(stBytes))
		slice.ExplicitBzero(stBytes)
	}

	return resp, nil
}
