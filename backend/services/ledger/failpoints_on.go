//go:build failpoints

package ledger

import "sync/atomic"

// FailpointHook is called at named points in the transaction and trust-write
// paths. Test-only (build tag `failpoints`); never present in release binaries.
var FailpointHook atomic.Pointer[func(name string)]

// FailpointsCompiledIn is a marker symbol checked by the release pipeline.
const FailpointsCompiledIn = true

func failpoint(name string) {
	if h := FailpointHook.Load(); h != nil {
		(*h)(name)
	}
}
