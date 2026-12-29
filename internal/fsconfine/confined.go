package fsconfine

import (
	"fmt"
	"os"

	kitfsconfine "github.com/bonjoski/kit/fsconfine"
)

// ValidateFilePath cleans path and returns normalized path, parent directory, and base filename.
func ValidateFilePath(path string) (clean, dir, base string, err error) {
	return kitfsconfine.ValidateFilePath(path)
}

// OpenConfinedParentDir descends from the filesystem root (or allowed Darwin system root)
// strictly via kernel-confined os.Root.Lstat + os.Root.OpenRoot, rejecting symlinked or
// non-directory ancestor segments while optionally creating missing directories with perm.
func OpenConfinedParentDir(parentDir string, perm os.FileMode, create bool) (*os.Root, error) {
	root, _, err := kitfsconfine.OpenConfinedParentDir(parentDir, perm, create)
	return root, err
}

// OpenConfinedRegularRead opens path strictly inside an os.OpenRoot-confined parent directory,
// refusing symbolic links and non-regular files both before and after open.
func OpenConfinedRegularRead(path string) (*os.Root, *os.File, string, error) {
	clean, dir, base, err := ValidateFilePath(path)
	if err != nil {
		return nil, nil, "", err
	}
	root, err := OpenConfinedParentDir(dir, 0o700, false)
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

	f, err := root.OpenFile(base, os.O_RDONLY|nonBlockOpenFlag|noFollowOpenFlag, 0)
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
	if !os.SameFile(lfi, fi) || !fi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, clean, fmt.Errorf("path %q is not a regular file or identity changed", clean)
	}

	return root, f, clean, nil
}
