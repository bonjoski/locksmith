package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/slice"
	"github.com/bonjoski/locksmith/v2/pkg/ux"
	"github.com/spf13/cobra"
)

// KubeExecCredential implements Kubernetes client.authentication.k8s.io/v1 ExecCredential.
type KubeExecCredential struct {
	APIVersion string                   `json:"apiVersion"`
	Kind       string                   `json:"kind"`
	Status     KubeExecCredentialStatus `json:"status"`
}

// KubeExecCredentialStatus carries the short-lived bearer token returned to kubectl.
type KubeExecCredentialStatus struct {
	Token               string `json:"token"`
	ExpirationTimestamp string `json:"expirationTimestamp,omitempty"`
}

var kubeTokenTTLSeconds int

var kubeTokenCmd = &cobra.Command{
	Use:   "kube-token <cluster>",
	Short: "Emit Kubernetes client.authentication.k8s.io/v1 ExecCredential JSON from Locksmith",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cluster := strings.TrimSpace(args[0])
		if cluster == "" || strings.ContainsAny(cluster, "/\\\x00 \t\r\n") || strings.Contains(cluster, "..") {
			return fmt.Errorf("invalid Kubernetes cluster name %q", args[0])
		}
		if ls == nil {
			return fmt.Errorf("locksmith vault is not initialized")
		}

		opts := ls.Options
		if opts.AuditIdentity == "" {
			opts.AuditIdentity = "kube:exec_credential:" + cluster
		}

		tokBytes, err := ls.GetWithOptions("kube/"+cluster+"/token", opts)
		if err != nil || len(tokBytes) == 0 {
			tokBytes, err = ls.GetWithOptions("kube/"+cluster, opts)
		}
		if err != nil || len(tokBytes) == 0 {
			if nonInteractive {
				return &ux.FixForwardError{
					Tool:           "locksmith",
					Code:           "ERR_BIOMETRIC_INTERACTION_REQUIRED",
					Summary:        fmt.Sprintf("Kubernetes token for cluster %q unavailable in non-interactive mode", cluster),
					RemediationCmd: fmt.Sprintf("locksmith add kube/%s/token", cluster),
					WhyOneLiner:    "Headless subagents fail fast with exit 82 rather than blocking on biometric prompts.",
					ExitCode:       82,
				}
			}
			return fmt.Errorf("kubernetes token 'kube/%s/token' not found in Locksmith vault", cluster)
		}
		defer slice.ExplicitBzero(tokBytes)

		ttl := time.Duration(kubeTokenTTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		resp := KubeExecCredential{
			APIVersion: "client.authentication.k8s.io/v1",
			Kind:       "ExecCredential",
			Status: KubeExecCredentialStatus{
				Token:               strings.TrimSpace(string(tokBytes)),
				ExpirationTimestamp: time.Now().UTC().Add(ttl).Format(time.RFC3339),
			},
		}

		enc := json.NewEncoder(cmd.OutOrStdout())
		enc.SetEscapeHTML(false)
		return enc.Encode(resp)
	},
}

func init() {
	rootCmd.AddCommand(kubeTokenCmd)
	kubeTokenCmd.Flags().IntVar(&kubeTokenTTLSeconds, "ttl", 300, "Advertised token expiration window in seconds")
}
