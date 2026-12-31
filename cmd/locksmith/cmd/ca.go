package cmd

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/bonjoski/locksmith/v2/pkg/ca"
	"github.com/bonjoski/locksmith/v2/pkg/locksmith"
	"github.com/spf13/cobra"
)

const (
	secretRootCAKey   = "ca:root:key"
	secretRootCACert  = "ca:root:cert"
	secretRootPQCKey  = "ca:root:pqc:key"
	secretRootPQCCert = "ca:root:pqc:cert"
	secretBridgeKey   = "ca:bridge:masterkey"
)

type caOptions struct {
	customCADir string
}

func (o *caOptions) defaultCADir() string {
	if o.customCADir != "" {
		return o.customCADir
	}
	if env := os.Getenv("LOCKSMITH_CA_DIR"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".locksmith/ca"
	}
	return filepath.Join(home, ".locksmith", "ca")
}

func getDefaultCertsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".locksmith/certs"
	}
	return filepath.Join(home, ".locksmith", "certs")
}

func newCACmd(app *App) *cobra.Command {
	opts := &caOptions{}
	cmd := &cobra.Command{
		Use:     "ca",
		GroupID: GroupIdentity,
		Short:   "[Human-Interactive] Hardware-bound sovereign Certificate Authority (CA) and SPIFFE SVIDs",
		Long: `Manage the local hardware-bound Certificate Authority (CA) for the Bonjoski security ecosystem.
Allows creating a sovereign local Root CA anchored in your hardware enclave, issuing trusted
HTTPS server certificates for local loopback daemons (Aegisbox, local proxies), and mutual TLS (mTLS) client certificates.`,
	}
	cmd.PersistentFlags().StringVar(&opts.customCADir, "ca-dir", "", "Custom CA directory (defaults to ~/.locksmith/ca or LOCKSMITH_CA_DIR)")

	cmd.AddCommand(
		newCAInitCmd(app, opts),
		newCAIssueCmd(app, opts),
		newCATrustCmd(app, opts),
		newCAStatusCmd(app, opts),
		newCAContainerExportCmd(app, opts),
		newCAServeSpiffeCmd(app, opts),
		newCADeriveBridgeTokenCmd(app, opts),
	)
	return cmd
}

func writeKeyFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if rmErr := os.Remove(tmpPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			_ = rmErr
		}
	}()

	if err := tmpFile.Chmod(mode); err != nil {
		if closeErr := tmpFile.Close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		if closeErr := tmpFile.Close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		if closeErr := tmpFile.Close(); closeErr != nil {
			return errors.Join(err, closeErr)
		}
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func getKeychainSecretPEM(ls *locksmith.Locksmith, key string) []byte {
	if ls == nil {
		return nil
	}
	secret, err := ls.GetWithMetadata(key)
	if err != nil || len(secret.Value) == 0 {
		return nil
	}
	if block, _ := pem.Decode(secret.Value); block != nil {
		return append([]byte(nil), secret.Value...)
	}
	return nil
}

func getKeychainSecretRaw(ls *locksmith.Locksmith, key string) []byte {
	if ls == nil {
		return nil
	}
	secret, err := ls.GetWithMetadata(key)
	if err != nil || len(secret.Value) == 0 {
		return nil
	}
	return append([]byte(nil), secret.Value...)
}

func readCADiskFile(path string, required bool) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if required {
			return nil, fmt.Errorf("root CA file not found at %s. Please run 'locksmith ca init' first", path)
		}
		return nil, nil
	}
	return data, nil
}

func loadRootCA(ls *locksmith.Locksmith, caDir string) (*ca.CA, error) {
	certData := getKeychainSecretPEM(ls, secretRootCACert)
	keyData := getKeychainSecretPEM(ls, secretRootCAKey)
	pqcCertData := getKeychainSecretPEM(ls, secretRootPQCCert)
	pqcKeyData := getKeychainSecretPEM(ls, secretRootPQCKey)

	var err error
	if len(certData) == 0 {
		certData, err = readCADiskFile(filepath.Join(caDir, "root-ca.crt"), true)
		if err != nil {
			return nil, err
		}
	}
	if len(keyData) == 0 {
		keyPath := filepath.Join(caDir, "root-ca.key")
		keyData, err = readCADiskFile(keyPath, true)
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(os.Stderr, "⚠️  SECURITY WARNING: Root CA private key loaded from unsealed disk storage (%s).\n", keyPath)
	}
	if len(pqcCertData) == 0 {
		var readErr error
		pqcCertData, readErr = readCADiskFile(filepath.Join(caDir, "root-ca-pqc.crt"), false)
		if readErr != nil {
			pqcCertData = nil
		}
	}
	if len(pqcKeyData) == 0 {
		var readErr error
		pqcKeyData, readErr = readCADiskFile(filepath.Join(caDir, "root-ca-pqc.key"), false)
		if readErr != nil {
			pqcKeyData = nil
		}
	}

	return ca.LoadDualCA(certData, keyData, pqcCertData, pqcKeyData)
}
