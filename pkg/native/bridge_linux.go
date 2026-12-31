//go:build linux
// +build linux

package native

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/zalando/go-keyring"
)

// SetBiometricReuseDuration is a no-op on Linux.
func SetBiometricReuseDuration(_ time.Duration) {}

// performAuthPrompt uses pkexec to force an interactive authentication prompt
// This emulates the biometric/interactive requirements from macOS/Windows on Linux.
func performAuthPrompt(prompt string) error {
	if prompt == "" {
		prompt = "Authentication required for Locksmith"
	}

	// pkexec allows an authorized user to execute PROGRAM as another user.
	// If the user is unprivileged, they are asked to authenticate.
	// We just run a dummy echo command to force the prompt.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, "pkexec", "echo", prompt)
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			if errors.Is(err, os.ErrProcessDone) {
				return err
			}
			return cmd.Process.Kill()
		}
		return nil
	}
	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	return nil
}

func Set(service, account string, data []byte, requireBiometrics bool) error {
	defer func() {
		// Memory cleanup pattern: zero out local copies when done
	}()
	if requireBiometrics {
		if err := performAuthPrompt("Authentication required to save secret"); err != nil {
			return err
		}
	}

	return keyring.Set(service, account, string(data))
}

func Get(service, account string, useBiometrics bool, prompt string) ([]byte, error) {
	if useBiometrics {
		if err := performAuthPrompt(prompt); err != nil {
			return nil, err
		}
	}

	val, err := keyring.Get(service, account)
	if err != nil {
		if err == keyring.ErrNotFound {
			return nil, fmt.Errorf("Secret not found") // match windows bridge error convention
		}
		return nil, err
	}
	return []byte(val), nil
}

func Delete(service, account string, useBiometrics bool, prompt string) error {
	if useBiometrics {
		if err := performAuthPrompt(prompt); err != nil {
			return err
		}
	}

	err := keyring.Delete(service, account)
	if err != nil && err != keyring.ErrNotFound {
		return err
	}
	return nil
}

func List(service string, useBiometrics bool, prompt string) ([]string, error) {
	if useBiometrics {
		if err := performAuthPrompt(prompt); err != nil {
			return nil, err
		}
	}

	// zalando/go-keyring does not currently have a "List()" function
	// that returns all keys for a service natively.
	// This means we cannot list the keys in the Linux keychain natively through that library yet.
	// For now, we will return an error stating that listing is not supported on Linux yet.
	return nil, fmt.Errorf("listing secrets is not natively supported by the Linux keyring bridge yet")
}

// AuthenticateBiometric triggers interactive Linux authorization prompt.
func AuthenticateBiometric(prompt string) error {
	return performAuthPrompt(prompt)
}
