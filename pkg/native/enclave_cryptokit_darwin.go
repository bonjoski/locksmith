//go:build darwin && locksmith_enclave
// +build darwin,locksmith_enclave

package native

/*
#cgo darwin,arm64 LDFLAGS: ${SRCDIR}/build/liblocksmith_enclave_arm64.a -framework CryptoKit -framework Foundation -framework LocalAuthentication -framework Security -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -lswiftCore
#cgo darwin,amd64 LDFLAGS: ${SRCDIR}/build/liblocksmith_enclave_amd64.a -framework CryptoKit -framework Foundation -framework LocalAuthentication -framework Security -L/usr/lib/swift -Wl,-rpath,/usr/lib/swift -lswiftCore
#include <stdlib.h>
#include <string.h>
#include "enclave_cryptokit_darwin.h"

static void enclave_ck_zero_and_free(uint8_t *buf, size_t len) {
  if (buf != NULL) {
    if (len > 0) {
      memset(buf, 0, len);
    }
    free(buf);
  }
}
*/
import "C"
import (
	"errors"
	"time"
	"unsafe"
)

// ErrEnclaveUnsupported indicates hardware Secure Enclave key custody is unavailable on this platform.
var ErrEnclaveUnsupported = errors.New("hardware Secure Enclave is not supported on this platform")

// EnclaveIsAvailable reports whether Apple Silicon Secure Enclave hardware is available on this host.
func EnclaveIsAvailable() bool {
	return bool(C.enclave_ck_is_available())
}

// SetEnclaveCachePolicy configures macOS Touch ID reuse duration and in-process LAContext session TTL
// for Secure Enclave signing (0 disables caching and prompts on every signature).
func SetEnclaveCachePolicy(biometricReuse, sessionTTL time.Duration) {
	reuseSecs := biometricReuse.Seconds()
	if reuseSecs < 0 {
		reuseSecs = 0
	}
	sessSecs := sessionTTL.Seconds()
	if sessSecs < 0 {
		sessSecs = 0
	}
	C.enclave_ck_set_cache_policy(C.double(reuseSecs), C.double(sessSecs))
}

// ClearEnclaveSession immediately invalidates any cached Secure Enclave LAContext session.
func ClearEnclaveSession() {
	C.enclave_ck_clear_session()
}

// EnclaveGenerateP256 generates a non-exportable NIST P-256 private key inside the
// Apple Secure Enclave via Apple CryptoKit (no Data Protection Keychain entitlements required),
// persists its hardware-UID-wrapped opaque dataRepresentation in the macOS Keychain, and
// returns its uncompressed X9.62 public key bytes (0x04 || X || Y).
func EnclaveGenerateP256(tag string, requireBiometrics bool) ([]byte, error) {
	cTag := C.CString(tag)
	defer C.free(unsafe.Pointer(cTag))

	var outData *C.uint8_t
	var outLen C.size_t
	var outErr *C.char
	rc := C.enclave_ck_generate_p256(cTag, C.bool(requireBiometrics), &outData, &outLen, &outErr)
	defer C.enclave_ck_zero_and_free(outData, outLen)
	if outErr != nil {
		defer C.free(unsafe.Pointer(outErr))
	}
	if rc != 0 {
		if outErr != nil {
			return nil, errors.New(C.GoString(outErr))
		}
		return nil, errors.New("Secure Enclave P-256 key generation failed")
	}
	return C.GoBytes(unsafe.Pointer(outData), C.int(outLen)), nil
}

// EnclaveSignP256 signs raw message bytes inside the Apple Secure Enclave using
// ECDSA-SHA256 without exporting private key material into Go heap RAM.
// Returns an ASN.1 DER-encoded ECDSA signature.
func EnclaveSignP256(tag string, data []byte) ([]byte, error) {
	cTag := C.CString(tag)
	defer C.free(unsafe.Pointer(cTag))

	var cData *C.uint8_t
	if len(data) > 0 {
		cData = (*C.uint8_t)(C.CBytes(data))
		defer C.enclave_ck_zero_and_free(cData, C.size_t(len(data)))
	}

	var outData *C.uint8_t
	var outLen C.size_t
	var outErr *C.char
	rc := C.enclave_ck_sign_p256(cTag, cData, C.size_t(len(data)), &outData, &outLen, &outErr)
	defer C.enclave_ck_zero_and_free(outData, outLen)
	if outErr != nil {
		defer C.free(unsafe.Pointer(outErr))
	}
	if rc != 0 {
		if outErr != nil {
			return nil, errors.New(C.GoString(outErr))
		}
		return nil, errors.New("Secure Enclave signing failed")
	}
	sig := C.GoBytes(unsafe.Pointer(outData), C.int(outLen))
	defer func() {
		// Buffer ownership transfers to caller; zeroing of C copy handled above.
		_ = len(sig)
	}()
	return sig, nil
}

// EnclaveDeleteP256 removes a Secure Enclave key handle identified by tag.
func EnclaveDeleteP256(tag string) error {
	cTag := C.CString(tag)
	defer C.free(unsafe.Pointer(cTag))

	var outErr *C.char
	rc := C.enclave_ck_delete_p256(cTag, &outErr)
	if outErr != nil {
		defer C.free(unsafe.Pointer(outErr))
	}
	if rc != 0 {
		if outErr != nil {
			return errors.New(C.GoString(outErr))
		}
		return errors.New("failed to delete Secure Enclave key handle")
	}
	return nil
}
