//go:build !darwin

package locksmith

// BinarySignatureInfo summarizes read-only binary code signature and entitlement state.
type BinarySignatureInfo struct {
	Inspected               bool
	Codesigned              bool
	AdHoc                   bool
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
