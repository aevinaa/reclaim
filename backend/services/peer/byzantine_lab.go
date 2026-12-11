//go:build lab

package peer

// ByzantineCompiledIn reports that this binary contains the lab-only Byzantine
// behaviour (skipping voting rules 1–2 and revocation checks on request). It is
// built only with `-tags lab` and never into release binaries (checklist F4).
const ByzantineCompiledIn = true

// LabBuildMarker is searched for by the release pipeline; it must not appear in
// release binaries.
var LabBuildMarker = "RECLAIM-LAB-BYZANTINE-BUILD"
