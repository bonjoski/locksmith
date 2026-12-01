//go:build !darwin
// +build !darwin

package native

import (
	"errors"
	"time"
)

// ErrEnclaveUnsupported indicates hardware Secure Enclave key custody is unavailable on this platform.
var ErrEnclaveUnsupported = errors.New("hardware Secure Enclave is not supported on this platform")

// EnclaveIsAvailable reports false on non-Darwin hosts.
func EnclaveIsAvailable() bool {
	return false
}

// SetEnclaveCachePolicy is a no-op on non-Darwin hosts.
func SetEnclaveCachePolicy(_, _ time.Duration) {}

// ClearEnclaveSession is a no-op on non-Darwin hosts.
func ClearEnclaveSession() {}

// EnclaveGenerateP256 is unsupported on non-Darwin hosts.
func EnclaveGenerateP256(tag string, requireBiometrics bool) ([]byte, error) {
	return nil, ErrEnclaveUnsupported
}

// EnclaveSignP256 is unsupported on non-Darwin hosts.
func EnclaveSignP256(tag string, data []byte) ([]byte, error) {
	defer func() {
		// Memory cleanup pattern: no secret bytes allocated on unsupported platforms
	}()
	return nil, ErrEnclaveUnsupported
}

// EnclaveDeleteP256 is unsupported on non-Darwin hosts.
func EnclaveDeleteP256(tag string) error {
	return ErrEnclaveUnsupported
}
