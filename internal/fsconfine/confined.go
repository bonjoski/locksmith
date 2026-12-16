package fsconfine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func isAllowedSystemRootSymlink(prefix string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if prefix != "/var" && prefix != "/tmp" && prefix != "/etc" {
		return false
	}
	st, err := os.Stat(prefix)
	return err == nil && st.IsDir()
}

// ValidateFilePath cleans path and returns normalized path, parent directory, and base filename.
func ValidateFilePath(path string) (clean, dir, base string, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", "", "", errors.New("empty file path")
	}
	clean = filepath.Clean(trimmed)
	dir = filepath.Dir(clean)
	base = filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", "", "", fmt.Errorf("invalid file path %q", path)
	}
	return clean, dir, base, nil
}

func resolveRootPrefixAndParts(parentDir string) (string, []string, error) {
	absDir, err := filepath.Abs(parentDir)
	if err != nil {
		return "", nil, fmt.Errorf("resolve confined directory %q: %w", parentDir, err)
	}
	cleaned := filepath.Clean(absDir)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	prefix := vol + string(filepath.Separator)
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, string(filepath.Separator))
	}

	rootPrefix := prefix
	if len(parts) > 0 {
		candidate := filepath.Join(prefix, parts[0])
		if isAllowedSystemRootSymlink(candidate) {
			rootPrefix = candidate
			parts = parts[1:]
		}
	}
	return rootPrefix, parts, nil
}

func descendConfinedSegment(root *os.Root, parentDir, seg string, perm os.FileMode, create bool) (*os.Root, error) {
	st, lErr := root.Lstat(seg)
	if errors.Is(lErr, os.ErrNotExist) {
		if !create {
			return nil, os.ErrNotExist
		}
		if mkErr := root.Mkdir(seg, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return nil, fmt.Errorf("create confined dir %q: %w", seg, mkErr)
		}
		st, lErr = root.Lstat(seg)
	}
	if lErr != nil {
		return nil, fmt.Errorf("lstat confined dir %q: %w", seg, lErr)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlinked directory %q (segment %q)", parentDir, seg)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("path %q component %q is not a directory", parentDir, seg)
	}
	nextRoot, oErr := root.OpenRoot(seg)
	if oErr != nil {
		return nil, fmt.Errorf("descend confined dir %q: %w", seg, oErr)
	}
	return nextRoot, nil
}

// OpenConfinedParentDir descends from the filesystem root (or allowed Darwin system root)
// strictly via kernel-confined os.Root.Lstat + os.Root.OpenRoot, rejecting symlinked or
// non-directory ancestor segments while optionally creating missing directories with perm.
func OpenConfinedParentDir(parentDir string, perm os.FileMode, create bool) (*os.Root, error) {
	rootPrefix, parts, err := resolveRootPrefixAndParts(parentDir)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(rootPrefix)
	if err != nil {
		return nil, fmt.Errorf("open confined root %q: %w", rootPrefix, err)
	}

	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		nextRoot, dErr := descendConfinedSegment(root, parentDir, seg, perm, create)
		_ = root.Close()
		if dErr != nil {
			return nil, dErr
		}
		root = nextRoot
	}
	return root, nil
}

// OpenConfinedRegularRead opens path strictly inside an os.OpenRoot-confined parent directory,
// refusing symbolic links and non-regular files both before and after open.
func OpenConfinedRegularRead(path string) (*os.Root, *os.File, string, error) {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return nil, nil, "", err
	}
	root, err := OpenConfinedParentDir(dir, 0700, false)
	if err != nil {
		return nil, nil, clean, err
	}

	lfi, err := root.Lstat(base)
	if err != nil {
		_ = root.Close()
		return nil, nil, clean, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		_ = root.Close()
		return nil, nil, clean, fmt.Errorf("refusing symlinked file %q", clean)
	}
	if !lfi.Mode().IsRegular() {
		_ = root.Close()
		return nil, nil, clean, fmt.Errorf("path %q is not a regular file", clean)
	}

	f, err := root.OpenFile(base, os.O_RDONLY|nonBlockOpenFlag, 0)
	if err != nil {
		_ = root.Close()
		return nil, nil, clean, err
	}

	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, clean, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, clean, fmt.Errorf("path %q is not a regular file", clean)
	}

	return root, f, clean, nil
}
