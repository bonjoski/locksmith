//go:build darwin

package locksmith

import (
	"debug/macho"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/native"
)

// BinarySignatureInfo summarizes read-only Mach-O code signature and Hardened Runtime state.
type BinarySignatureInfo struct {
	Inspected               bool
	Codesigned              bool
	ValidSignature          bool
	AdHoc                   bool
	HardenedRuntime         bool
	DeveloperID             bool
	AppleDevelopment        bool
	TeamID                  string
	Identifier              string
	Authority               string
	Flags                   uint32
	ValidityStatus          int32
	HasKeychainEntitlements bool
	EntitlementsFound       bool
	Detail                  string
}

// InspectExecutableSignature inspects the running Mach-O binary's code signature via
// Apple Security.framework (read-only, zero subprocesses, zero Touch ID prompts).
func InspectExecutableSignature(exePath string) BinarySignatureInfo {
	if strings.ContainsRune(exePath, 0) {
		return BinarySignatureInfo{Detail: "invalid executable path"}
	}
	if strings.TrimSpace(exePath) == "" {
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return BinarySignatureInfo{Detail: "unable to resolve executable path"}
		}
	}

	resolved, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		resolved = filepath.Clean(exePath)
	}

	fi, err := os.Stat(resolved)
	if err != nil {
		return BinarySignatureInfo{Detail: "unable to open executable"}
	}
	if !fi.Mode().IsRegular() {
		return BinarySignatureInfo{Detail: "not a readable Mach-O executable"}
	}

	if !isMachOFile(resolved) {
		return BinarySignatureInfo{Detail: "not a readable Mach-O executable"}
	}

	nativeInfo := native.InspectCodeSignature(resolved)
	if !nativeInfo.Inspected {
		detail := nativeInfo.Error
		if detail == "" {
			detail = "Mach-O code signature blob could not be parsed"
		}
		return BinarySignatureInfo{
			Inspected:      true,
			Codesigned:     true,
			ValidSignature: false,
			ValidityStatus: nativeInfo.ValidityStatus,
			Detail:         detail,
		}
	}

	info := BinarySignatureInfo{
		Inspected:               true,
		Codesigned:              nativeInfo.Codesigned,
		ValidSignature:          nativeInfo.ValidSignature,
		AdHoc:                   nativeInfo.AdHoc,
		HardenedRuntime:         nativeInfo.HardenedRuntime,
		DeveloperID:             nativeInfo.DeveloperID,
		AppleDevelopment:        nativeInfo.AppleDevelopment,
		TeamID:                  nativeInfo.TeamID,
		Identifier:              nativeInfo.Identifier,
		Authority:               nativeInfo.Authority,
		Flags:                   nativeInfo.Flags,
		ValidityStatus:          nativeInfo.ValidityStatus,
		HasKeychainEntitlements: nativeInfo.HasKeychainEntitlements,
		EntitlementsFound:       nativeInfo.EntitlementsFound,
	}
	info.Detail = describeSignatureInfo(info)
	return info
}

func isMachOFile(path string) bool {
	f, err := os.Open(path) // #nosec G304 -- inspects self executable or caller-supplied binary path read-only
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()

	if mf, err := macho.NewFile(f); err == nil {
		_ = mf.Close()
		return true
	}
	if ff, err := macho.NewFatFile(f); err == nil {
		_ = ff.Close()
		return true
	}
	return false
}

func describeSignatureInfo(info BinarySignatureInfo) string {
	if !info.Codesigned {
		return "Mach-O binary is unsigned"
	}
	if !info.ValidSignature {
		return fmt.Sprintf("Mach-O code signature failed validation (OSStatus %d)", info.ValidityStatus)
	}
	if info.AdHoc {
		if info.HardenedRuntime {
			return "Mach-O binary is ad-hoc signed (Hardened Runtime enabled, no Team ID)"
		}
		return "Mach-O binary is ad-hoc signed (no Team ID)"
	}
	if info.DeveloperID || info.AppleDevelopment {
		certKind := "Developer ID"
		if info.AppleDevelopment && !info.DeveloperID {
			certKind = "Apple Development"
		}
		if info.TeamID != "" && info.HardenedRuntime {
			return fmt.Sprintf("Signed with %s (%s) and Hardened Runtime; using login keychain + LocalAuthentication", certKind, info.TeamID)
		}
		if info.TeamID == "" {
			return fmt.Sprintf("Signed with %s without Team ID (flags=0x%x)", certKind, info.Flags)
		}
		return fmt.Sprintf("Signed with %s (%s) without Hardened Runtime (flags=0x%x, missing 0x10000(runtime))", certKind, info.TeamID, info.Flags)
	}
	return fmt.Sprintf("Mach-O binary is signed with an untrusted/non-Apple certificate (TeamID=%q, flags=0x%x)", info.TeamID, info.Flags)
}
