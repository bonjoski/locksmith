package locksmith

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/locksmith/v2/pkg/protocol"
)

func isHexDigest(s string, width int) bool {
	if len(s) != width {
		return false
	}
	for i := 0; i < width; i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func isHexDigest64(s string) bool  { return isHexDigest(s, 64) }
func isHexDigest128(s string) bool { return isHexDigest(s, 128) }

func matchPathRule(target, exePath, canonicalPath string) bool {
	if target == "" {
		return false
	}
	if exePath != "" && exePath == target {
		return true
	}
	if canonicalPath != "" {
		if targetCanon, err := filepath.EvalSymlinks(target); err == nil && targetCanon == canonicalPath {
			return true
		}
		if canonicalPath == target {
			return true
		}
	}
	return false
}

func matchesBinaryRule(rule, exePath, canonicalPath, exeHashSHA512, exeHashSHA256 string) bool {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return false
	}
	lower := strings.ToLower(rule)
	switch {
	case strings.HasPrefix(lower, "sha512:"):
		return exeHashSHA512 != "" && strings.EqualFold(exeHashSHA512, rule)
	case isHexDigest128(rule):
		return exeHashSHA512 != "" && strings.EqualFold(exeHashSHA512, "sha512:"+rule)
	case strings.HasPrefix(lower, "sha256:"):
		return exeHashSHA256 != "" && strings.EqualFold(exeHashSHA256, rule)
	case isHexDigest64(rule):
		return exeHashSHA256 != "" && strings.EqualFold(exeHashSHA256, "sha256:"+rule)
	case strings.HasPrefix(lower, "path:"):
		return matchPathRule(rule[5:], exePath, canonicalPath)
	default:
		return matchPathRule(rule, exePath, canonicalPath)
	}
}

func ruleListNeedsSHA512(rules []string) bool {
	for _, r := range rules {
		trimmed := strings.TrimSpace(r)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "sha512:") || isHexDigest128(trimmed) {
			return true
		}
	}
	return false
}

func ruleListNeedsSHA256(rules []string) bool {
	for _, r := range rules {
		trimmed := strings.TrimSpace(r)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "sha256:") || isHexDigest64(trimmed) {
			return true
		}
	}
	return false
}

func canonicalizeExePath(exePath string) string {
	if exePath == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil && resolved != "" {
		return resolved
	}
	return exePath
}

func resolveExeHashes(canonicalPath, providedHash string, allowList, denyList []string) (sha512Hash, sha256Hash string, err error) {
	lowerProvided := strings.ToLower(strings.TrimSpace(providedHash))
	switch {
	case strings.HasPrefix(lowerProvided, "sha512:"):
		sha512Hash = providedHash
	case strings.HasPrefix(lowerProvided, "sha256:"):
		sha256Hash = providedHash
	}

	need512 := ruleListNeedsSHA512(denyList) || ruleListNeedsSHA512(allowList)
	need256 := ruleListNeedsSHA256(denyList) || ruleListNeedsSHA256(allowList)

	if need512 && sha512Hash == "" && canonicalPath != "" {
		h, hErr := protocol.HashFile(canonicalPath)
		if hErr != nil {
			return "", "", fmt.Errorf("failed to compute SHA-512 hash of binary %q for access control: %w", canonicalPath, hErr)
		}
		sha512Hash = h
	}
	if need256 && sha256Hash == "" && canonicalPath != "" {
		h, hErr := protocol.HashFileSHA256(canonicalPath)
		if hErr != nil {
			return "", "", fmt.Errorf("failed to compute legacy SHA-256 hash of binary %q for access control: %w", canonicalPath, hErr)
		}
		sha256Hash = h
	}
	return sha512Hash, sha256Hash, nil
}

// CheckBinaryAccessForExecutable enforces binary allow/deny lists against a caller's
// kernel-resolved executable path and/or SHA-512 hash (with legacy SHA-256 rule compatibility).
func CheckBinaryAccessForExecutable(exePath, exeHash string, allowList, denyList []string) error {
	if len(allowList) == 0 && len(denyList) == 0 {
		return nil
	}
	if exePath == "" && exeHash == "" {
		return fmt.Errorf("binary access control requires attested executable path or hash")
	}

	canonicalPath := canonicalizeExePath(exePath)
	sha512Hash, sha256Hash, err := resolveExeHashes(canonicalPath, exeHash, allowList, denyList)
	if err != nil {
		return err
	}

	label := exePath
	if label == "" {
		label = exeHash
	}

	// Deny list takes precedence
	for _, d := range denyList {
		if matchesBinaryRule(d, exePath, canonicalPath, sha512Hash, sha256Hash) {
			return fmt.Errorf("binary %s is explicitly denied by access control", label)
		}
	}

	// If an allow list is defined, the binary must match at least one entry
	if len(allowList) > 0 {
		for _, a := range allowList {
			if matchesBinaryRule(a, exePath, canonicalPath, sha512Hash, sha256Hash) {
				return nil
			}
		}
		return fmt.Errorf("binary %s is not in allowed list", label)
	}

	return nil
}

func (l *Locksmith) checkBinaryAccessWithOptions(opts Options) error {
	allowList := opts.AllowBinaries
	denyList := opts.DenyBinaries
	if l != nil && l.Config != nil {
		if len(allowList) == 0 {
			allowList = l.Config.AccessControl.AllowBinaries
		}
		if len(denyList) == 0 {
			denyList = l.Config.AccessControl.DenyBinaries
		}
	}

	if len(allowList) == 0 && len(denyList) == 0 {
		return nil
	}

	// When peer identity is supplied (e.g. IPC / DaemonServer / LeaseManager),
	// ALWAYS evaluate the peer's kernel-attested executable path/hash rather than os.Executable().
	if opts.PeerInstalled || opts.PeerExePath != "" || opts.PeerExeHash != "" {
		return CheckBinaryAccessForExecutable(opts.PeerExePath, opts.PeerExeHash, allowList, denyList)
	}

	execPath, err := os.Executable()
	if err != nil {
		return err
	}
	return CheckBinaryAccessForExecutable(execPath, "", allowList, denyList)
}

// checkBinaryAccess enforces binary whitelisting before accessing secrets.
// It checks the deny list first, then the allow list (if provided).
func (l *Locksmith) checkBinaryAccess() error {
	if l == nil {
		return nil
	}
	return l.checkBinaryAccessWithOptions(l.Options)
}
