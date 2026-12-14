//go:build !darwin

package native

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

// InspectCodeSignature returns an uninspected stub on non-darwin platforms.
func InspectCodeSignature(_ string) CodeSignInfo {
	return CodeSignInfo{
		Inspected: false,
		Error:     "macOS code signature inspection applies only on darwin",
	}
}
