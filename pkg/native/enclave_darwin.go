//go:build darwin
// +build darwin

package native

/*
#cgo LDFLAGS: -framework Foundation -framework Security
#include <stdlib.h>
#include "enclave_darwin.h"
*/
import "C"
import (
	"errors"
	"unsafe"
)

// ErrEnclaveUnsupported indicates hardware Secure Enclave key custody is unavailable on this platform.
var ErrEnclaveUnsupported = errors.New("hardware Secure Enclave is not supported on this platform")

// EnclaveGenerateP256 generates a non-exportable NIST P-256 private key inside the
// Apple Secure Enclave and returns its uncompressed X9.62 public key bytes (0x04 || X || Y).
func EnclaveGenerateP256(tag string, requireBiometrics bool) ([]byte, error) {
	cTag := C.CString(tag)
	defer C.free(unsafe.Pointer(cTag))

	res := C.enclave_generate_p256(cTag, C.bool(requireBiometrics))
	defer C.free_enclave_result(res)

	if res.error != nil {
		return nil, errors.New(C.GoString(res.error))
	}
	return C.GoBytes(unsafe.Pointer(res.data), C.int(res.length)), nil
}

// EnclaveSignP256 signs raw message bytes inside the Apple Secure Enclave using
// ECDSA-SHA256 without exporting private key material into Go heap RAM.
// Returns an ASN.1 DER-encoded ECDSA signature.
func EnclaveSignP256(tag string, data []byte) ([]byte, error) {
	cTag := C.CString(tag)
	defer C.free(unsafe.Pointer(cTag))

	var cData *C.uchar
	if len(data) > 0 {
		cData = (*C.uchar)(C.CBytes(data))
		defer C.free(unsafe.Pointer(cData))
	}

	res := C.enclave_sign_p256(cTag, cData, C.size_t(len(data)))
	defer C.free_enclave_result(res)

	if res.error != nil {
		return nil, errors.New(C.GoString(res.error))
	}
	return C.GoBytes(unsafe.Pointer(res.data), C.int(res.length)), nil
}

// EnclaveDeleteP256 removes a Secure Enclave key handle identified by tag.
func EnclaveDeleteP256(tag string) error {
	cTag := C.CString(tag)
	defer C.free(unsafe.Pointer(cTag))

	cErr := C.enclave_delete_p256(cTag)
	if cErr != nil {
		defer C.free(unsafe.Pointer(cErr))
		return errors.New(C.GoString(cErr))
	}
	return nil
}
