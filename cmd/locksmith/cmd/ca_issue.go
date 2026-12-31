package cmd

import (
	"context"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bonjoski/locksmith/v2/pkg/ca"
	"github.com/bonjoski/locksmith/v2/pkg/epvp"
	"github.com/spf13/cobra"
)

type caInitOptions struct {
	commonName           string
	org                  string
	days                 int
	autoTrust            bool
	allowUnsealedDiskKey bool
	permittedDNS         []string
	permittedIP          []string
	permittedURI         []string
	allowBroadDomains    bool
}

func newCAInitCmd(app *App, parent *caOptions) *cobra.Command {
	opts := &caInitOptions{}
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize the sovereign Dual-Root Certificate Authority (ECDSA P-384 + ML-DSA-87)",
		Long: `Generate a new self-signed Dual-Root Certificate Authority (CA) combining classical ECDSA P-384
and Post-Quantum ML-DSA-87 (NIST FIPS 204 Level 5).
The Root CA private keys are securely sealed inside your platform enclave (macOS Keychain with Touch ID).
The public classical certificate is exported to ~/.locksmith/ca/root-ca.crt (trusted by macOS Keychain).
The public post-quantum certificate is exported to ~/.locksmith/ca/root-ca-pqc.crt.
A unified dual bundle is exported to ~/.locksmith/ca/root-ca-dual.crt.
Use --trust to automatically install the classical Root CA into the macOS system trust store.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCAInitCmd(app, parent, opts, cmd)
		},
	}
	cmd.Flags().StringVar(&opts.commonName, "common-name", ca.DefaultCAName, "Common Name for the Root CA")
	cmd.Flags().StringVar(&opts.org, "org", ca.DefaultCAOrganization, "Organization name for the Root CA")
	cmd.Flags().IntVar(&opts.days, "days", ca.DefaultCAValidityDays, "Validity duration in days for the Root CA")
	cmd.Flags().BoolVar(&opts.autoTrust, "trust", false, "Automatically install the Classical Root CA into the macOS system trust store")
	cmd.Flags().BoolVar(&opts.allowUnsealedDiskKey, "allow-unsealed-disk-keys", false, "Allow storing unsealed plaintext root keys on disk (for headless/CI environments)")
	cmd.Flags().StringSliceVar(&opts.permittedDNS, "permitted-dns", nil, "Permitted DNS domains for RFC 5280 Name Constraints (e.g. localhost,.localhost)")
	cmd.Flags().StringSliceVar(&opts.permittedIP, "permitted-ip", nil, "Permitted IP ranges for RFC 5280 Name Constraints (e.g. 127.0.0.0/8,::1/128)")
	cmd.Flags().StringSliceVar(&opts.permittedURI, "permitted-uri", nil, "Permitted URI domains for RFC 5280 Name Constraints (e.g. bonjoski.local)")
	cmd.Flags().BoolVar(&opts.allowBroadDomains, "allow-broad-domains", false, "Allow broad private TLDs (.local / .internal) in Name Constraints")
	return cmd
}

func sealRootCAInEnclave(app *App, newCA *ca.CA, days int) bool {
	if app.Locksmith == nil {
		return false
	}
	expiresAt := time.Now().Add(time.Duration(days) * 24 * time.Hour)
	err1 := app.Locksmith.SetWithContext(secretRootCAKey, append([]byte(nil), newCA.KeyPEM...), expiresAt, app.BiometricReqs, "token", "locksmith-ca", "", nil)
	err2 := app.Locksmith.SetWithContext(secretRootCACert, append([]byte(nil), newCA.CertPEM...), expiresAt, false, "token", "locksmith-ca", "", nil)
	if len(newCA.PQCKeyPEM) > 0 {
		if pqcErr := app.Locksmith.SetWithContext(secretRootPQCKey, append([]byte(nil), newCA.PQCKeyPEM...), expiresAt, app.BiometricReqs, "token", "locksmith-ca", "", nil); pqcErr != nil {
			return false
		}
		if pqcErr := app.Locksmith.SetWithContext(secretRootPQCCert, append([]byte(nil), newCA.PQCCertPEM...), expiresAt, false, "token", "locksmith-ca", "", nil); pqcErr != nil {
			return false
		}
	}
	return err1 == nil && err2 == nil
}

func persistOrCleanRootCAKeys(cmd *cobra.Command, newCA *ca.CA, rootKeyPath, pqcKeyPath string, enclaveSealed, allowUnsealed bool) error {
	if !enclaveSealed && !allowUnsealed {
		return errors.New("fatal: failed to seal Root CA private keys in platform enclave (macOS Keychain). Refusing to store unsealed private keys on disk. Pass --allow-unsealed-disk-keys to explicitly opt-in for headless or container environments")
	}
	if !allowUnsealed {
		for _, p := range []string{rootKeyPath, pqcKeyPath} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "warning: failed cleaning up %s: %v\n", p, err)
			}
		}
		return nil
	}
	if err := writeKeyFileAtomic(rootKeyPath, newCA.KeyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write %s: %w", rootKeyPath, err)
	}
	if len(newCA.PQCKeyPEM) > 0 {
		if err := writeKeyFileAtomic(pqcKeyPath, newCA.PQCKeyPEM, 0600); err != nil {
			return fmt.Errorf("failed to write %s: %w", pqcKeyPath, err)
		}
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "⚠️  SECURITY WARNING: Root CA private keys written to unsealed disk storage (%s).\n", rootKeyPath)
	return nil
}

func writeRootCAPublicCerts(newCA *ca.CA, rootCertPath, pqcCertPath, dualCertPath string) error {
	if err := writeKeyFileAtomic(rootCertPath, newCA.CertPEM, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", rootCertPath, err)
	}
	if len(newCA.PQCCertPEM) > 0 {
		if err := writeKeyFileAtomic(pqcCertPath, newCA.PQCCertPEM, 0644); err != nil {
			return fmt.Errorf("failed to write %s: %w", pqcCertPath, err)
		}
	}
	if len(newCA.DualCertPEM) > 0 {
		if err := writeKeyFileAtomic(dualCertPath, newCA.DualCertPEM, 0644); err != nil {
			return fmt.Errorf("failed to write %s: %w", dualCertPath, err)
		}
	}
	return nil
}

func printAndTrustRootCA(cmd *cobra.Command, newCA *ca.CA, days int, rootCertPath, pqcCertPath, dualCertPath string, autoTrust bool) error {
	classicalFingerprint := sha512.Sum512(newCA.Certificate.Raw)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "💎 Successfully initialized Sovereign Dual-Root CA:\n")
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   1. Classical Root (ECDSA P-384 / CNSA 1.0 Fallback):\n")
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Subject:     %s\n", newCA.Certificate.Subject.CommonName)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Valid Until: %s (%d days)\n", newCA.Certificate.NotAfter.Format(time.RFC822), days)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Fingerprint: %X\n", classicalFingerprint)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Cert Path:   %s\n", rootCertPath)
	if newCA.PQCCertificate != nil {
		pqcFingerprint := sha512.Sum512(newCA.PQCCertificate.Raw)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   2. Post-Quantum Root (ML-DSA-87 / NIST FIPS 204):\n")
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Subject:     %s\n", newCA.PQCCertificate.Subject.CommonName)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Algorithm:   ML-DSA-87 (FIPS 204 Level 5)\n")
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Fingerprint: %X\n", pqcFingerprint)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Cert Path:   %s\n", pqcCertPath)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Dual Bundle:    %s\n", dualCertPath)
	if !autoTrust {
		_, _ = fmt.Fprintln(cmd.OutOrStdout(), "\n👉 To trust this CA system-wide in macOS, run:\n   locksmith ca trust")
		return nil
	}
	if err := validateRootSecurityProfile(newCA.Certificate); err != nil {
		return fmt.Errorf("refusing to trust insecure root certificate: %w\nRun 'locksmith ca trust --force-unconstrained' to override", err)
	}
	if err := ca.TrustInSystemTrustStore(rootCertPath); err != nil {
		return fmt.Errorf("failed to install cert in trust store: %w", err)
	}
	_, _ = fmt.Fprintln(cmd.OutOrStdout(), "✔ Classical Root CA successfully trusted in macOS system trust store.")
	return nil
}

func runCAInitCmd(app *App, parent *caOptions, opts *caInitOptions, cmd *cobra.Command) error {
	caDir := parent.defaultCADir()
	if err := os.MkdirAll(caDir, 0700); err != nil {
		return fmt.Errorf("failed to create CA directory %s: %w", caDir, err)
	}

	rootCertPath := filepath.Join(caDir, "root-ca.crt")
	rootKeyPath := filepath.Join(caDir, "root-ca.key")
	pqcCertPath := filepath.Join(caDir, "root-ca-pqc.crt")
	pqcKeyPath := filepath.Join(caDir, "root-ca-pqc.key")
	dualCertPath := filepath.Join(caDir, "root-ca-dual.crt")

	permittedIPNets, err := validateInitConfig(opts.permittedDNS, opts.permittedURI, opts.permittedIP, opts.allowBroadDomains)
	if err != nil {
		return err
	}
	newCA, err := ca.GenerateRootCAWithConfig(ca.RootCAConfig{
		CommonName:          opts.commonName,
		Organization:        opts.org,
		ValidityDays:        opts.days,
		PermittedDNSDomains: opts.permittedDNS,
		PermittedIPRanges:   permittedIPNets,
		PermittedURIDomains: opts.permittedURI,
	})
	if err != nil {
		return fmt.Errorf("failed to generate Dual Root CA: %w", err)
	}
	if err := writeRootCAPublicCerts(newCA, rootCertPath, pqcCertPath, dualCertPath); err != nil {
		return err
	}
	enclaveSealed := sealRootCAInEnclave(app, newCA, opts.days)
	if err := persistOrCleanRootCAKeys(cmd, newCA, rootKeyPath, pqcKeyPath, enclaveSealed, opts.allowUnsealedDiskKey); err != nil {
		return err
	}
	return printAndTrustRootCA(cmd, newCA, opts.days, rootCertPath, pqcCertPath, dualCertPath, opts.autoTrust)
}

type caIssueOptions struct {
	serverHosts []string
	isClient    bool
	clientName  string
	days        int
	outCert     string
	outKey      string
	spiffeID    string
	ttl         time.Duration
}

func newCAIssueCmd(app *App, parent *caOptions) *cobra.Command {
	opts := &caIssueOptions{}
	cmd := &cobra.Command{
		Use:   "issue",
		Short: "Issue dual TLS server, client, or ephemeral SPIFFE SVID certificates (ECDSA P-384 + ML-DSA-87) signed by the Root CA",
		Long: `Generate and sign X.509 certificates using the sovereign Dual-Root CA.
Produces both classical ECDSA P-384 and post-quantum ML-DSA-87 certificates.
Defaults to generating server certificates for 127.0.0.1 and localhost.
Use --client to issue mTLS agent authentication certificates.
Use --spiffe to issue short-lived ephemeral SPIFFE X.509-SVIDs (with --ttl).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCAIssueCmd(app, parent, opts, cmd)
		},
	}
	cmd.Flags().StringSliceVar(&opts.serverHosts, "domain", []string{"127.0.0.1", "localhost"}, "Domain names and IP addresses for the server certificate")
	cmd.Flags().BoolVar(&opts.isClient, "client", false, "Issue a client certificate for mutual TLS (mTLS)")
	cmd.Flags().StringVar(&opts.clientName, "name", "agent-client", "Client identity name for mTLS certificate")
	cmd.Flags().IntVar(&opts.days, "days", ca.DefaultCertValidity, "Validity duration in days for the issued certificate")
	cmd.Flags().StringVar(&opts.outCert, "out-cert", "", "Output path for the certificate file")
	cmd.Flags().StringVar(&opts.outKey, "out-key", "", "Output path for the private key file")
	cmd.Flags().StringVar(&opts.spiffeID, "spiffe", "", "Issue an ephemeral SPIFFE X.509-SVID (e.g. spiffe://bonjoski.local/ns/dev/sa/api)")
	cmd.Flags().DurationVar(&opts.ttl, "ttl", 0, "Ephemeral certificate validity duration (e.g. 15m, 1h, 24h)")
	return cmd
}

func resolveIssueTTL(opts *caIssueOptions) (time.Duration, error) {
	if opts.spiffeID != "" {
		if opts.ttl <= 0 {
			return ca.DefaultSVIDTTL, nil
		}
		return opts.ttl, nil
	}
	effectiveDays := opts.days
	if effectiveDays <= 0 {
		effectiveDays = ca.DefaultCertValidity
	}
	if effectiveDays > 3650 {
		if err := checkCACommandPolicy(3651*24*time.Hour, opts.spiffeID); err != nil {
			return 0, err
		}
		return 0, newPolicyBlockFixForward("LOCKSMITH_POLICY_CERT_DENIED", &epvp.PolicyError{
			Field:   "max_cert_ttl_hours",
			Code:    "POLICY_BLOCK",
			Message: "requested certificate validity days exceeds safe upper bound (3650d)",
		}, "Certificate validity days must not overflow duration checks.")
	}
	return time.Duration(effectiveDays) * 24 * time.Hour, nil
}

func issueDualBundle(rootCA *ca.CA, opts *caIssueOptions) (*ca.IssuedCertBundle, string, string, error) {
	if opts.spiffeID != "" {
		spiffeID, err := ca.ParseSPIFFEID(opts.spiffeID)
		if err != nil {
			return nil, "", "", fmt.Errorf("invalid --spiffe argument: %w", err)
		}
		pathParts := strings.Split(strings.Trim(spiffeID.Path(), "/"), "/")
		baseName := "svid"
		if len(pathParts) > 0 && pathParts[len(pathParts)-1] != "" {
			baseName = fmt.Sprintf("svid-%s", pathParts[len(pathParts)-1])
		}
		bundle, err := rootCA.IssueDualSVID(&ca.SVIDProfile{
			SPIFFEID: spiffeID,
			Hosts:    opts.serverHosts,
			TTL:      opts.ttl,
		})
		if err != nil {
			return nil, "", "", fmt.Errorf("failed to issue dual SPIFFE SVID certificates: %w", err)
		}
		return bundle, "SPIFFE SVID", baseName, nil
	}
	if opts.isClient {
		clientName := opts.clientName
		if clientName == "" {
			clientName = "agent-client"
		}
		bundle, err := rootCA.IssueDualClientCert(clientName, opts.days)
		if err != nil {
			return nil, "", "", fmt.Errorf("failed to issue dual client certificates: %w", err)
		}
		return bundle, "client", clientName, nil
	}
	hosts := opts.serverHosts
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1", "localhost"}
	}
	bundle, err := rootCA.IssueDualServerCert(hosts, opts.days)
	if err != nil {
		return nil, "", "", fmt.Errorf("failed to issue dual server certificates: %w", err)
	}
	return bundle, "server", "server", nil
}

func writeIssuedBundleFiles(bundle *ca.IssuedCertBundle, outCert, outKey, pqcCertPath, pqcKeyPath, dualCertPath string) error {
	if err := writeKeyFileAtomic(outCert, bundle.CertPEM, 0644); err != nil {
		return fmt.Errorf("failed to write certificate to %s: %w", outCert, err)
	}
	if err := writeKeyFileAtomic(outKey, bundle.KeyPEM, 0600); err != nil {
		return fmt.Errorf("failed to write private key to %s: %w", outKey, err)
	}
	if len(bundle.PQCCertPEM) > 0 {
		if err := writeKeyFileAtomic(pqcCertPath, bundle.PQCCertPEM, 0644); err != nil {
			return fmt.Errorf("failed to write PQC certificate to %s: %w", pqcCertPath, err)
		}
		if err := writeKeyFileAtomic(pqcKeyPath, bundle.PQCKeyPEM, 0600); err != nil {
			return fmt.Errorf("failed to write PQC private key to %s: %w", pqcKeyPath, err)
		}
	}
	if len(bundle.DualCertPEM) > 0 {
		if err := writeKeyFileAtomic(dualCertPath, bundle.DualCertPEM, 0644); err != nil {
			return fmt.Errorf("failed to write dual certificate bundle to %s: %w", dualCertPath, err)
		}
	}
	return nil
}

func printIssuedBundle(cmd *cobra.Command, opts *caIssueOptions, bundle *ca.IssuedCertBundle, certType, baseName, outCert, outKey, pqcCertPath, pqcKeyPath, dualCertPath string) {
	if opts.spiffeID != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "💎 Successfully issued dual %s certificates:\n", certType)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   SPIFFE ID:          %s\n", opts.spiffeID)
		ttlDisplay := opts.ttl
		if ttlDisplay <= 0 {
			ttlDisplay = ca.DefaultSVIDTTL
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Validity (TTL):     %s\n", ttlDisplay)
		if len(opts.serverHosts) > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   SANs:               %s\n", strings.Join(opts.serverHosts, ", "))
		}
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "💎 Successfully issued dual %s certificates (valid %d days):\n", certType, opts.days)
		if !opts.isClient {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   SANs:               %s\n", strings.Join(opts.serverHosts, ", "))
		} else {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Identity:           %s\n", baseName)
		}
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Classical Cert:     %s\n", outCert)
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Classical Key:      %s\n", outKey)
	if len(bundle.PQCCertPEM) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Post-Quantum Cert:  %s (ML-DSA-87)\n", pqcCertPath)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Post-Quantum Key:   %s\n", pqcKeyPath)
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Dual Bundle:        %s\n", dualCertPath)
}

func runCAIssueCmd(app *App, parent *caOptions, opts *caIssueOptions, cmd *cobra.Command) error {
	effectiveTTL, err := resolveIssueTTL(opts)
	if err != nil {
		return err
	}
	if err := checkCACommandPolicy(effectiveTTL, opts.spiffeID); err != nil {
		return err
	}
	rootCA, err := loadRootCA(app.Locksmith, parent.defaultCADir())
	if err != nil {
		return err
	}
	certsDir := getDefaultCertsDir()
	if err := os.MkdirAll(certsDir, 0700); err != nil {
		return fmt.Errorf("failed to create certs directory %s: %w", certsDir, err)
	}
	bundle, certType, baseName, err := issueDualBundle(rootCA, opts)
	if err != nil {
		return err
	}
	outCert, outKey := opts.outCert, opts.outKey
	if outCert == "" {
		outCert = filepath.Join(certsDir, fmt.Sprintf("%s.crt", baseName))
	}
	if outKey == "" {
		outKey = filepath.Join(certsDir, fmt.Sprintf("%s.key", baseName))
	}
	pqcCertPath := filepath.Join(certsDir, fmt.Sprintf("%s-pqc.crt", baseName))
	pqcKeyPath := filepath.Join(certsDir, fmt.Sprintf("%s-pqc.key", baseName))
	dualCertPath := filepath.Join(certsDir, fmt.Sprintf("%s-dual.crt", baseName))
	if err := writeIssuedBundleFiles(bundle, outCert, outKey, pqcCertPath, pqcKeyPath, dualCertPath); err != nil {
		return err
	}
	printIssuedBundle(cmd, opts, bundle, certType, baseName, outCert, outKey, pqcCertPath, pqcKeyPath, dualCertPath)
	return nil
}

func newCATrustCmd(_ *App, parent *caOptions) *cobra.Command {
	var untrust bool
	var forceUnconstrained bool
	cmd := &cobra.Command{
		Use:   "trust",
		Short: "Install or remove the Classical Root CA from the macOS trust store",
		RunE: func(cmd *cobra.Command, args []string) error {
			rootCertPath := filepath.Join(parent.defaultCADir(), "root-ca.crt")
			if _, err := os.Stat(rootCertPath); os.IsNotExist(err) {
				return fmt.Errorf("root CA not found at %s. Run 'locksmith ca init' first", rootCertPath)
			}

			if untrust {
				if err := ca.UntrustFromSystemTrustStore(rootCertPath); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "✔ Successfully removed Root CA from macOS trust store.")
			} else {
				certBytes, err := os.ReadFile(rootCertPath)
				if err != nil {
					return err
				}
				block, _ := pem.Decode(certBytes)
				if block == nil {
					return errors.New("failed decoding Root CA PEM certificate")
				}
				parsedCert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return fmt.Errorf("failed parsing Root CA certificate: %w", err)
				}
				if err := validateRootSecurityProfile(parsedCert); err != nil && !forceUnconstrained {
					return fmt.Errorf("security violation: refusing to install Root CA into macOS system trust store: %w. Run 'locksmith ca init' to generate a properly constrained root, or pass --force-unconstrained to override", err)
				}

				if err := ca.TrustInSystemTrustStore(rootCertPath); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "✔ Successfully installed and trusted Root CA in macOS trust store.")
			}

			return nil
		},
	}
	cmd.Flags().BoolVar(&untrust, "untrust", false, "Remove the Classical Root CA from the macOS trust store")
	cmd.Flags().BoolVar(&forceUnconstrained, "force-unconstrained", false, "Force installing a Root CA into trust store even if it lacks RFC 5280 Name Constraints")
	return cmd
}

func newCAStatusCmd(app *App, parent *caOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Display Dual-Root CA status, expiration, and fingerprints",
		RunE: func(cmd *cobra.Command, args []string) error {
			caDir := parent.defaultCADir()
			rootCA, err := loadRootCA(app.Locksmith, caDir)
			if err != nil {
				return err
			}

			classicalFingerprint := sha512.Sum512(rootCA.Certificate.Raw)
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "💎 Sovereign Dual-Root Certificate Authority Status:")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   1. Classical Root (ECDSA P-384 / CNSA 1.0 Fallback):\n")
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Common Name:  %s\n", rootCA.Certificate.Subject.CommonName)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Organization: %s\n", strings.Join(rootCA.Certificate.Subject.Organization, ", "))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Valid From:   %s\n", rootCA.Certificate.NotBefore.Format(time.RFC822))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Expires:      %s\n", rootCA.Certificate.NotAfter.Format(time.RFC822))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Fingerprint:  %X\n", classicalFingerprint)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Cert Path:    %s\n", filepath.Join(caDir, "root-ca.crt"))

			if rootCA.PQCCertificate != nil {
				pqcFingerprint := sha512.Sum512(rootCA.PQCCertificate.Raw)
				pqcAlg := rootCA.PQCCertificate.SignatureAlgorithm.String()
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   2. Post-Quantum Root (%s / NIST FIPS 204):\n", pqcAlg)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Common Name:  %s\n", rootCA.PQCCertificate.Subject.CommonName)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Algorithm:    %s\n", pqcAlg)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Fingerprint:  %X\n", pqcFingerprint)
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "      Cert Path:    %s\n", filepath.Join(caDir, "root-ca-pqc.crt"))
			}

			dualPath := filepath.Join(caDir, "root-ca-dual.crt")
			if _, err := os.Stat(dualPath); err == nil {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Dual Bundle:     %s\n", dualPath)
			}

			return nil
		},
	}
}

type caExportOptions struct {
	outDir      string
	format      string
	name        string
	spiffeID    string
	ttl         time.Duration
	serverHosts []string
	renew       bool
}

func newCAContainerExportCmd(app *App, parent *caOptions) *cobra.Command {
	opts := &caExportOptions{}
	cmd := &cobra.Command{
		Use:     "container-export",
		Aliases: []string{"export"},
		Short:   "Export short-lived container certificates and trust bundles for Docker, Envoy, or K3s",
		Long: `Generate and atomically export short-lived X.509 SVID certificates into a container mount directory.
Enforces strict 0700 directory permissions and 0600 private key permissions.
Supports atomic rotation and background auto-renewal with --renew.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.outDir == "" {
				return errors.New("--out-dir is required for container-export")
			}
			effectiveTTL := opts.ttl
			if effectiveTTL <= 0 {
				effectiveTTL = ca.DefaultSVIDTTL
			}
			effectiveSpiffe := opts.spiffeID
			if effectiveSpiffe == "" {
				defaultName := opts.name
				if defaultName == "" {
					defaultName = "workload"
				}
				effectiveSpiffe = fmt.Sprintf("spiffe://bonjoski.local/ns/dev/sa/%s", defaultName)
			}
			if err := checkCACommandPolicy(effectiveTTL, effectiveSpiffe); err != nil {
				return err
			}

			rootCA, err := loadRootCA(app.Locksmith, parent.defaultCADir())
			if err != nil {
				return err
			}

			spiffeID, err := ca.ParseSPIFFEID(effectiveSpiffe)
			if err != nil {
				return fmt.Errorf("invalid --spiffe argument: %w", err)
			}

			profile := &ca.SVIDProfile{
				SPIFFEID: spiffeID,
				Hosts:    opts.serverHosts,
				TTL:      opts.ttl,
			}

			exportOpts := &ca.ExportOptions{
				OutDir:  opts.outDir,
				Format:  ca.ExportFormat(opts.format),
				Name:    opts.name,
				Profile: profile,
			}

			if err := rootCA.ExportContainerCerts(exportOpts); err != nil {
				return fmt.Errorf("container export failed: %w", err)
			}

			files, resolveErr := ca.ResolveFilenames(exportOpts.Format, exportOpts.Name)
			if resolveErr != nil {
				return fmt.Errorf("failed resolving container export filenames: %w", resolveErr)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "💎 Successfully exported container certificates (%s format):\n", exportOpts.Format)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Directory:   %s (0700)\n", exportOpts.OutDir)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Certificate: %s\n", filepath.Join(exportOpts.OutDir, files.CertName))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Private Key: %s (0600)\n", filepath.Join(exportOpts.OutDir, files.KeyName))
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "   Trust Root:  %s\n", filepath.Join(exportOpts.OutDir, files.CAName))

			if opts.renew {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "🔄 Starting background auto-renewal loop (renewing at half TTL)...\n")
				parentCtx := cmd.Context()
				if parentCtx == nil {
					parentCtx = context.Background()
				}
				sigCtx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
				defer stop()

				stopCh := make(chan struct{})
				exited := make(chan struct{})
				go func() {
					defer close(exited)
					<-sigCtx.Done()
					stop()
					close(stopCh)
				}()
				defer func() {
					stop()
					<-exited
				}()

				return rootCA.AutoRotateLoop(exportOpts, stopCh, func() {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "✔ [%s] Ephemeral SVID certificates atomically rotated in %s\n", time.Now().Format("15:04:05"), exportOpts.OutDir)
				})
			}

			return nil
		},
	}
	cmd.Flags().StringVar(&opts.outDir, "out-dir", "", "Target directory for exported container certificates (required)")
	cmd.Flags().StringVar(&opts.format, "format", "docker", "Export format: docker, envoy, or k3s")
	cmd.Flags().StringVar(&opts.name, "name", "", "Workload service name for file naming (e.g. backend)")
	cmd.Flags().StringVar(&opts.spiffeID, "spiffe", "", "SPIFFE ID for the workload certificate")
	cmd.Flags().DurationVar(&opts.ttl, "ttl", ca.DefaultSVIDTTL, "Ephemeral certificate validity duration (e.g. 15m, 1h, 2h)")
	cmd.Flags().StringSliceVar(&opts.serverHosts, "domain", nil, "Optional SAN domain names and IP addresses")
	cmd.Flags().BoolVar(&opts.renew, "renew", false, "Run background auto-renewal loop to refresh certs at half-TTL")
	return cmd
}
