//go:build !windows

package sig

import (
	"fmt"
	"os"
	"path/filepath"
)

func restrictToOwner(path string) error { return os.Chmod(path, 0o600) }

// CheckPrivatePermissions refuses key files with any group/other permission bits.
func CheckPrivatePermissions(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("key %s: %w", filepath.Base(path), err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("key %s has permissions %v; must be 0600", filepath.Base(path), st.Mode().Perm())
	}
	return nil
}
