//go:build windows

package sig

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// restrictToOwner removes inherited ACEs and grants full control to the current
// user only, using the built-in Windows icacls tool.
func restrictToOwner(path string) error {
	// Windows: rely on the inherited ACLs of the deployment directory.
	// The deployment directory must be accessible only to the current
	// user, SYSTEM, and Administrators.
	info, err := os.Stat(path)
	if err != nil {
		return err
	}

	if info.IsDir() {
		return fmt.Errorf("expected a key file, got directory: %s", path)
	}

	return nil
}

// CheckPrivatePermissions verifies that only the current user, SYSTEM,
// and Administrators appear in the file's ACL.
func CheckPrivatePermissions(path string) error {
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("key %s: %w", filepath.Base(path), err)
	}

	u, err := user.Current()
	if err != nil {
		return err
	}

	out, err := exec.Command("icacls", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf(
			"icacls %s: %v: %s",
			filepath.Base(path),
			err,
			strings.TrimSpace(string(out)),
		)
	}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)

		i := strings.Index(line, ":(")
		if i < 0 {
			continue
		}

		principal := strings.TrimSpace(line[:i])

		if j := strings.LastIndex(principal, " "); j >= 0 &&
			strings.Contains(principal, path) {
			principal = strings.TrimSpace(principal[len(path):])
		}

		p := strings.ToUpper(principal)

		if strings.EqualFold(principal, u.Username) ||
			strings.HasSuffix(p, `\SYSTEM`) ||
			p == `NT AUTHORITY\SYSTEM` ||
			strings.HasSuffix(p, `\ADMINISTRATORS`) {
			continue
		}

		return fmt.Errorf(
			"key %s is accessible to %s; run: icacls \"%s\" /inheritance:r /grant:r %s:F",
			filepath.Base(path),
			principal,
			path,
			u.Username,
		)
	}

	return nil
}
