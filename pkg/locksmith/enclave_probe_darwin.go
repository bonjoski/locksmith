//go:build darwin

package locksmith

import (
	"fmt"
	"runtime"

	"golang.org/x/sys/unix"
)

// probeLocalEnclaveReadOnly checks hardware Secure Enclave capability without triggering Touch ID.
func probeLocalEnclaveReadOnly() (CheckStatus, string, string) {
	if runtime.GOARCH == "arm64" {
		model, _ := unix.Sysctl("hw.model")
		if model == "" {
			model = "Apple Silicon"
		}
		return StatusPass, fmt.Sprintf("Apple Secure Enclave hardware available (%s, read-only probe; 0 Touch ID prompts)", model), ""
	}
	if v, err := unix.SysctlUint32("hw.optional.arm64"); err == nil && v == 1 {
		return StatusPass, "Apple Secure Enclave hardware available (arm64 host, read-only probe; 0 Touch ID prompts)", ""
	}
	return StatusWarn, "Intel macOS host detected; Secure Enclave availability depends on Apple T2 chip", "Verify Touch ID availability with 'locksmith step-up --status'"
}
