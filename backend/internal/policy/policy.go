// Package policy evaluates the signed Rego bundle in-process with the OPA Go
// library (ARCHITECTURE_V2 §13). Any error, timeout (200 ms) or undefined
// result is a deny. A service refuses to start if the bundle hash differs from
// the hash pinned in the EA-signed trust configuration.
//
// Real dependency: github.com/open-policy-agent/opa (v1 module path /v1/rego).
package policy

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
)

// Packages evaluated by RECLAIM; each exposes a boolean `allow`.
const (
	Operator = "operator"
	Recovery = "recovery"
	Peer     = "peer"
	Workload = "workload"
)

const evalTimeout = 200 * time.Millisecond

type Engine struct {
	hash    string
	queries map[string]rego.PreparedEvalQuery
}

// modules returns the non-test .rego files in dir, sorted by name.
func modules(dir string) ([]string, map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var names []string
	src := map[string]string{}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".rego") || strings.HasSuffix(n, "_test.rego") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, nil, err
		}
		names = append(names, n)
		src[n] = string(b)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, nil, fmt.Errorf("policy: no .rego modules in %s", dir)
	}
	return names, src, nil
}

// BundleHash is SHA-256 over "name\n<len>\ncontent" of every module in name order.
func BundleHash(dir string) (string, error) {
	names, src, err := modules(dir)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\n%d\n%s", n, len(src[n]), src[n])
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// Load compiles every package; it fails if the bundle hash is not wantHash.
func Load(ctx context.Context, dir, wantHash string) (*Engine, error) {
	got, err := BundleHash(dir)
	if err != nil {
		return nil, err
	}
	if wantHash == "" || got != wantHash {
		return nil, fmt.Errorf("policy: bundle hash %s does not match the hash pinned in the trust config (%s)", got, wantHash)
	}
	names, src, err := modules(dir)
	if err != nil {
		return nil, err
	}
	e := &Engine{hash: got, queries: map[string]rego.PreparedEvalQuery{}}
	for _, pkg := range []string{Operator, Recovery, Peer, Workload} {
		opts := []func(*rego.Rego){rego.Query("data.reclaim." + pkg + ".allow")}
		for _, n := range names {
			opts = append(opts, rego.Module(n, src[n]))
		}
		pq, err := rego.New(opts...).PrepareForEval(ctx)
		if err != nil {
			return nil, fmt.Errorf("policy: compile %s: %w", pkg, err)
		}
		e.queries[pkg] = pq
	}
	return e, nil
}

func (e *Engine) Hash() string { return e.hash }

// Allow evaluates data.reclaim.<pkg>.allow. Errors, timeouts and undefined are deny.
func (e *Engine) Allow(ctx context.Context, pkg string, input any) bool {
	if e == nil {
		return false
	}
	pq, ok := e.queries[pkg]
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, evalTimeout)
	defer cancel()
	rs, err := pq.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return false
	}
	return rs.Allowed()
}
