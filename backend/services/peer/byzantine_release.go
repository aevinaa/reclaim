//go:build !lab

package peer

// ByzantineCompiledIn is false in normal and release builds: the "byzantine" lab
// flag is refused and the honest-voting checks cannot be skipped.
const ByzantineCompiledIn = false

var LabBuildMarker = ""
