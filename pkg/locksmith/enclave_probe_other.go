//go:build !darwin

package locksmith

import (
	"os"
	"runtime"
)

// probeLocalEnclaveReadOnly checks hardware enclave / TPM2 capability without triggering interactive prompts.
func probeLocalEnclaveReadOnly() (CheckStatus, string, string) {
	if runtime.GOOS == "linux" {
		for _, dev := range []string{"/dev/tpmrm0", "/dev/tpm0"} {
			if _, err := os.Stat(dev); err == nil {
				return StatusPass, "Linux TPM2 device detected at " + dev + " (read-only probe)", ""
			}
		}
		return StatusWarn, "No Linux TPM2 device (/dev/tpmrm0 or /dev/tpm0) detected", "Install/enable TPM2 or Secret Service for hardware-backed sealing"
	}
	return StatusSkipped, "Read-only hardware enclave probe is not implemented on " + runtime.GOOS, ""
}
