package cmd

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/epvp"
	"github.com/bonjoski/locksmith/v2/pkg/spiffe"
	"github.com/spf13/cobra"
	"golang.org/x/time/rate"
)

type caServeSpiffeOptions struct {
	socket             string
	vsockPort          uint32
	trustDomain        string
	policyPath         string
	rateLimit          float64
	bridgeToken        string
	bridgeTokenFile    string
	bridgeKeyFile      string
	allowedCIDs        []uint
	noPersistBridgeKey bool
	allowUnsealedKey   bool
}

func resolveBridgeKey(keyFile string) ([]byte, error) {
	if keyFile != "" {
		data, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed reading bridge key file %s: %w", keyFile, err)
		}
		return data, nil
	}
	if envKey := os.Getenv("LOCKSMITH_BRIDGE_KEY"); envKey != "" {
		if decoded, err := hex.DecodeString(strings.TrimSpace(envKey)); err == nil {
			return decoded, nil
		}
		return []byte(envKey), nil
	}
	return nil, nil
}

func resolveBridgeCredentials(opts *caServeSpiffeOptions) (string, []byte, error) {
	bridgeToken := opts.bridgeToken
	if bridgeToken == "" && opts.bridgeTokenFile != "" {
		data, err := os.ReadFile(opts.bridgeTokenFile)
		if err != nil {
			return "", nil, fmt.Errorf("failed reading bridge token file %s: %w", opts.bridgeTokenFile, err)
		}
		bridgeToken = strings.TrimSpace(string(data))
	}
	if bridgeToken == "" {
		bridgeToken = os.Getenv("LOCKSMITH_BRIDGE_TOKEN")
	}

	bridgeKey, err := resolveBridgeKey(opts.bridgeKeyFile)
	if err != nil {
		return "", nil, err
	}
	if len(bridgeKey) > 0 && len(bridgeKey) < 32 {
		return "", nil, errors.New("bridge master key must be at least 32 bytes")
	}
	return bridgeToken, bridgeKey, nil
}

func sealBridgeSecretsInEnclave(app *App, cmd *cobra.Command, ws *spiffe.WorkloadServer) error {
	if app.Locksmith != nil && len(ws.BridgeKey()) > 0 {
		expiresAt := time.Now().Add(365 * 24 * time.Hour)
		err := app.Locksmith.SetWithContext(secretBridgeKey, ws.BridgeKey(), expiresAt, app.BiometricReqs, "token", "locksmith-spiffe", "", nil)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "🔒 Bridge master key securely sealed in platform hardware enclave.")
	}
	return nil
}

func persistBridgeKeyToDisk(cmd *cobra.Command, ws *spiffe.WorkloadServer, caDir string, allowUnsealed bool) {
	if len(ws.BridgeKey()) == 0 || !allowUnsealed {
		return
	}
	keyPath := filepath.Join(caDir, "bridge.key")
	if err := writeKeyFileAtomic(keyPath, ws.BridgeKey(), 0600); err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  Failed writing bridge key to %s: %v\n", keyPath, err)
		return
	}
	keyFp := sha512.Sum512(ws.BridgeKey())
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  SECURITY WARNING: Bridge master key written to unsealed disk storage (%s).\n", keyPath)
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "   Bridge Key:   Saved to %s (SHA-512: %x...)\n", keyPath, keyFp[:6])
}

func persistBridgeTokensToDisk(cmd *cobra.Command, ws *spiffe.WorkloadServer, caDir string, allowedCIDs []uint32, allowUnsealed bool) {
	if !allowUnsealed {
		return
	}
	if ws.BridgeToken() != "" {
		tokenPath := filepath.Join(caDir, "bridge.token")
		if err := writeKeyFileAtomic(tokenPath, []byte(ws.BridgeToken()+"\n"), 0600); err != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  Failed writing bridge token to %s: %v\n", tokenPath, err)
		} else {
			tokenFp := sha512.Sum512([]byte(ws.BridgeToken()))
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "   Bridge Token: Saved to %s (SHA-512: %x...)\n", tokenPath, tokenFp[:6])
		}
	}
	for _, cid := range allowedCIDs {
		derived := ws.DeriveBridgeToken(cid)
		if derived != "" && derived != ws.BridgeToken() {
			cidTokenPath := filepath.Join(caDir, fmt.Sprintf("bridge-cid-%d.token", cid))
			if err := writeKeyFileAtomic(cidTokenPath, []byte(derived+"\n"), 0600); err != nil {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  Failed writing per-CID bridge token to %s: %v\n", cidTokenPath, err)
			}
		}
	}
}

func saveAndLogBridgeSecrets(app *App, cmd *cobra.Command, ws *spiffe.WorkloadServer, caDir string, allowedCIDs []uint32, vsockPort uint32, noPersist bool, allowUnsealed bool) error {
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   VSock Bridge: 127.0.0.1:%d (Allowed CIDs: %v)\n", vsockPort, allowedCIDs)
	if noPersist {
		return nil
	}
	if err := os.MkdirAll(caDir, 0700); err != nil {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  Failed to create CA directory %s: %v\n", caDir, err)
		return fmt.Errorf("failed to create CA directory %s: %w", caDir, err)
	}

	if err := sealBridgeSecretsInEnclave(app, cmd, ws); err != nil {
		if !allowUnsealed {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  CRITICAL: Bridge master key could not be sealed in hardware enclave: %v\n", err)
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "   Refusing to start daemon with unsealed bridge key. To persist unsealed to disk, restart with --allow-unsealed-bridge-key.")
			return fmt.Errorf("bridge master key could not be sealed in hardware enclave: %w", err)
		}
	}
	persistBridgeKeyToDisk(cmd, ws, caDir, allowUnsealed)
	persistBridgeTokensToDisk(cmd, ws, caDir, allowedCIDs, allowUnsealed)
	return nil
}

func newCADeriveBridgeTokenCmd(app *App, parent *caOptions) *cobra.Command {
	var cid uint32
	var keyFile string
	cmd := &cobra.Command{
		Use:   "derive-bridge-token",
		Short: "Derive an authoritative bridge authentication token for a microVM CID",
		Long: `Derive a domain-separated bridge token for an Aegisbox microVM CID using HMAC-SHA512.
Enables dynamic provisioning of subagent microVMs without restarting the SPIFFE daemon.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cid < 3 {
				return fmt.Errorf("invalid microVM CID %d: must be >= 3", cid)
			}
			var keyBytes []byte
			if keyFile != "" {
				data, err := os.ReadFile(keyFile)
				if err != nil {
					return fmt.Errorf("failed reading bridge key file %s: %w", keyFile, err)
				}
				keyBytes = data
			} else if envKey := os.Getenv("LOCKSMITH_BRIDGE_KEY"); envKey != "" {
				if decoded, err := hex.DecodeString(strings.TrimSpace(envKey)); err == nil {
					keyBytes = decoded
				} else {
					keyBytes = []byte(envKey)
				}
			} else if enclaveKey := getKeychainSecretRaw(app.Locksmith, secretBridgeKey); len(enclaveKey) > 0 {
				keyBytes = enclaveKey
			} else {
				defaultKeyPath := filepath.Join(parent.defaultCADir(), "bridge.key")
				if data, err := os.ReadFile(defaultKeyPath); err == nil {
					keyBytes = data
				}
			}
			if len(keyBytes) == 0 {
				return errors.New("no bridge key found; specify --key-file, set LOCKSMITH_BRIDGE_KEY, or run 'locksmith ca serve-spiffe' first")
			}
			deriver, err := spiffe.NewBridgeTokenDeriver(keyBytes)
			if err != nil {
				return fmt.Errorf("invalid bridge key: %w", err)
			}
			token := deriver.DeriveToken(cid)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), token)
			return nil
		},
	}
	cmd.Flags().Uint32Var(&cid, "cid", 0, "Target Aegisbox microVM CID (required, >= 3)")
	if err := cmd.MarkFlagRequired("cid"); err != nil {
		panic(err)
	}
	cmd.Flags().StringVar(&keyFile, "key-file", "", "Path to bridge master HMAC key file")
	return cmd
}

func checkServeSpiffePolicy() error {
	epvpPol, epvpActive, envErr := epvp.LoadFromEnv()
	if envErr != nil {
		return newInvalidPolicyFixForward(envErr)
	}
	if epvpActive && !epvpPol.CertIssuanceEnabled {
		return newPolicyBlockFixForward("LOCKSMITH_POLICY_CERT_DENIED", &epvp.PolicyError{
			Field:   "cert_issuance_enabled",
			Code:    "POLICY_BLOCK",
			Message: "SPIFFE CA server is disabled by cert_issuance_enabled=false policy",
		}, "BONJOSKI_POLICY_LOCKSMITH disables certificate issuance.")
	}
	return nil
}

func validateAllowedCIDs(cids []uint) ([]uint32, error) {
	out := make([]uint32, 0, len(cids))
	for _, cid := range cids {
		if cid > math.MaxUint32 || cid < 3 {
			return nil, fmt.Errorf("invalid --allowed-cid %d: must be between 3 and %d", cid, uint32(math.MaxUint32))
		}
		out = append(out, uint32(cid))
	}
	return out, nil
}

func runWorkloadServerWithSignals(cmd *cobra.Command, ws *spiffe.WorkloadServer) error {
	parentCtx := cmd.Context()
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if ctxErr := parentCtx.Err(); ctxErr != nil {
		return ctxErr
	}
	sigCtx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	var exiting atomic.Bool
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		<-sigCtx.Done()
		stop()
		if exiting.Load() {
			return
		}
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\nShutting down SPIFFE Workload API server...")
		ctx, cancel := context.WithTimeout(context.WithoutCancel(parentCtx), 3*time.Second)
		defer cancel()
		if stopErr := ws.Stop(ctx); stopErr != nil {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  Error stopping SPIFFE server: %v\n", stopErr)
		}
	}()

	err := ws.Start()
	exiting.Store(true)
	stop()
	<-exited
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server error: %w", err)
	}
	return nil
}

func runCAServeSpiffeCmd(app *App, parent *caOptions, opts *caServeSpiffeOptions, cmd *cobra.Command) error {
	if err := checkServeSpiffePolicy(); err != nil {
		return err
	}
	allowedCIDs, err := validateAllowedCIDs(opts.allowedCIDs)
	if err != nil {
		return err
	}

	caDir := parent.defaultCADir()
	rootCA, err := loadRootCA(app.Locksmith, caDir)
	if err != nil {
		return err
	}

	trustDomain := opts.trustDomain
	if trustDomain == "" {
		trustDomain = spiffe.DefaultTrustDomain
	}

	pol, err := spiffe.LoadPolicy(opts.policyPath, trustDomain)
	if err != nil {
		return fmt.Errorf("failed loading spiffe policy: %w", err)
	}
	for _, warn := range pol.Warnings() {
		_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  SPIFFE Policy Warning: %s\n", warn)
	}
	pol.AllowedCIDs = append(pol.AllowedCIDs, allowedCIDs...)
	if opts.vsockPort > 0 && len(pol.AllowedCIDs) == 0 {
		return errors.New("fatal: --vsock-port requires at least one allowed microVM CID configured in policy.json or via --allowed-cid")
	}

	bridgeToken, bridgeKey, err := resolveBridgeCredentials(opts)
	if err != nil {
		return err
	}

	ws, err := spiffe.NewWorkloadServer(spiffe.ServerConfig{
		SocketPath:  opts.socket,
		VsockPort:   opts.vsockPort,
		BridgeToken: bridgeToken,
		BridgeKey:   bridgeKey,
		TrustDomain: trustDomain,
		Policy:      pol,
		CA:          rootCA,
		RateLimit:   rate.Limit(opts.rateLimit),
	})
	if err != nil {
		return fmt.Errorf("failed creating workload server: %w", err)
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "💎 Starting Sovereign SPIFFE Workload API Server...\n")
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Trust Domain: %s\n", trustDomain)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Socket Path:  %s (0600)\n", ws.SocketPath())
	if opts.vsockPort > 0 {
		if err := saveAndLogBridgeSecrets(app, cmd, ws, caDir, pol.AllowedCIDs, opts.vsockPort, opts.noPersistBridgeKey, opts.allowUnsealedKey); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Rate Limit:   %.0f req/s per UID\n", opts.rateLimit)
	return runWorkloadServerWithSignals(cmd, ws)
}

func newCAServeSpiffeCmd(app *App, parent *caOptions) *cobra.Command {
	opts := &caServeSpiffeOptions{}
	cmd := &cobra.Command{
		Use:   "serve-spiffe",
		Short: "Start the sovereign SPIFFE Workload API Unix domain socket daemon",
		Long: `Start the local SPIFFE Workload API daemon listening on a Unix domain socket.
Provides zero-dependency X.509-SVID issuance and attestation for local developer containers,
microservices, and Aegisbox microVMs with kernel-level peer attestation (Darwin LOCAL_PEERCRED, Linux SO_PEERCRED).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCAServeSpiffeCmd(app, parent, opts, cmd)
		},
	}
	cmd.Flags().StringVar(&opts.socket, "socket", "", "Socket path for the Workload API (default ~/.locksmith/spiffe/workload.sock)")
	cmd.Flags().Uint32Var(&opts.vsockPort, "vsock-port", 0, "Optional vsock port for Aegisbox microVM attestation (e.g. 9099)")
	cmd.Flags().StringVar(&opts.trustDomain, "trust-domain", spiffe.DefaultTrustDomain, "Sovereign trust domain authority")
	cmd.Flags().StringVar(&opts.policyPath, "policy", "", "Path to local policy.json file")
	cmd.Flags().Float64Var(&opts.rateLimit, "rate-limit", 10.0, "Attestation rate limit (requests per second per UID)")
	cmd.Flags().StringVar(&opts.bridgeToken, "bridge-token", "", "Pre-shared authorization token for loopback TCP vsock bridge")
	if err := cmd.Flags().MarkDeprecated("bridge-token", "use --bridge-token-file or LOCKSMITH_BRIDGE_TOKEN instead to avoid argument leaking in ps"); err != nil {
		panic(err)
	}
	cmd.Flags().StringVar(&opts.bridgeTokenFile, "bridge-token-file", "", "Path to file containing pre-shared bridge token")
	cmd.Flags().StringVar(&opts.bridgeKeyFile, "bridge-key-file", "", "Path to file containing 32-byte master HMAC bridge key")
	cmd.Flags().UintSliceVar(&opts.allowedCIDs, "allowed-cid", nil, "Allowed microVM CIDs for vsock bridge")
	cmd.Flags().BoolVar(&opts.noPersistBridgeKey, "no-persist-bridge-key", false, "Do not write bridge key or bridge tokens to disk")
	cmd.Flags().BoolVar(&opts.allowUnsealedKey, "allow-unsealed-bridge-key", false, "Explicitly allow persisting unsealed bridge master key to disk")
	return cmd
}
