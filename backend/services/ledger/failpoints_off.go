//go:build !failpoints

package ledger

// failpoint is a no-op in normal and release builds. Release CI verifies that no
// shipped binary was built with the `failpoints` tag (§6.6, §9.5.4).
func failpoint(string) {}
