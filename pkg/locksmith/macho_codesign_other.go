//go:build !darwin

package locksmith

// BinarySignatureInfo summarizes read-only binary code signature and Hardened Runtime state.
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

// InspectExecutableSignature returns an uninspected stub on non-darwin platforms.
func InspectExecutableSignature(_ string) BinarySignatureInfo {
	return BinarySignatureInfo{
		Inspected: false,
		Detail:    "Mach-O codesign inspection applies only on darwin",
	}
}
