//go:build darwin

package native

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <stdlib.h>
#include "codesign_darwin.h"
*/
import "C"
import (
	"strings"
	"unsafe"
)

// CodeSignInfo holds Security.framework static code signature verification metadata.
type CodeSignInfo struct {
	Inspected               bool
	Codesigned              bool
	ValidSignature          bool
	AdHoc                   bool
	HardenedRuntime         bool
	DeveloperID             bool
	AppleDevelopment        bool
	EntitlementsFound       bool
	HasKeychainEntitlements bool
	Flags                   uint32
	ValidityStatus          int32
	TeamID                  string
	Identifier              string
	Authority               string
	Error                   string
}

// InspectCodeSignature verifies and inspects a Mach-O binary via Apple Security.framework
// without spawning subprocesses or triggering Touch ID.
func InspectCodeSignature(path string) CodeSignInfo {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, 0) {
		return CodeSignInfo{
			Inspected: false,
			Error:     "invalid executable path",
		}
	}

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))

	cInfo := C.codesign_inspect_path(cPath)
	defer C.free_codesign_info(cInfo)

	out := CodeSignInfo{
		Inspected:               bool(cInfo.inspected),
		Codesigned:              bool(cInfo.codesigned),
		ValidSignature:          bool(cInfo.valid_signature),
		AdHoc:                   bool(cInfo.ad_hoc),
		HardenedRuntime:         bool(cInfo.hardened_runtime),
		DeveloperID:             bool(cInfo.developer_id),
		AppleDevelopment:        bool(cInfo.apple_development),
		EntitlementsFound:       bool(cInfo.entitlements_found),
		HasKeychainEntitlements: bool(cInfo.has_keychain_entitlements),
		Flags:                   uint32(cInfo.flags),
		ValidityStatus:          int32(cInfo.validity_status),
	}
	if cInfo.team_id != nil {
		out.TeamID = C.GoString(cInfo.team_id)
	}
	if cInfo.identifier != nil {
		out.Identifier = C.GoString(cInfo.identifier)
	}
	if cInfo.authority != nil {
		out.Authority = C.GoString(cInfo.authority)
	}
	if cInfo.error != nil {
		out.Error = C.GoString(cInfo.error)
	}
	return out
}
