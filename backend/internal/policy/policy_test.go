package policy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Requires the real OPA module (github.com/open-policy-agent/opa). Mirrors policy/policy_test.rego.
func TestPoliciesWithOPA(t *testing.T) {
	dir := filepath.Join("..", "..", "policy")
	h, err := BundleHash(dir)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Load(context.Background(), dir, h)
	if err != nil {
		t.Fatal(err)
	}
	op := func(roles ...string) map[string]any {
		return map[string]any{"id": "u1", "roles": roles, "status": "ACTIVE"}
	}
	cases := []struct {
		name string
		pkg  string
		in   map[string]any
		want bool
	}{
		{"auditor cannot approve", Operator, map[string]any{"operator": op("Auditor"), "required": []string{"recovery:approve"}}, false},
		{"admin cannot approve", Operator, map[string]any{"operator": op("SystemAdministrator"), "required": []string{"recovery:approve"}}, false},
		{"admin cannot initiate", Operator, map[string]any{"operator": op("SystemAdministrator"), "required": []string{"recovery:initiate"}}, false},
		{"self approval", Operator, map[string]any{"operator": op("RecoveryApprover"), "required": []string{"recovery:approve"}, "initiator": "u1"}, false},
		{"approver approves other", Operator, map[string]any{"operator": op("RecoveryApprover"), "required": []string{"recovery:approve"}, "initiator": "u2"}, true},
		{"lab needs lab mode", Operator, map[string]any{"operator": op("SecurityAnalyst"), "required": []string{"simulation:run"}, "lab_mode": false}, false},
		{"readonly cannot write", Workload, map[string]any{"mode": "request", "credential": "normal", "action": "ledger:write", "role_permissions": []string{"ledger:read"}, "token_permissions": []string{"ledger:read"}}, false},
		{"payment writes", Workload, map[string]any{"mode": "request", "credential": "normal", "action": "ledger:write", "role_permissions": []string{"ledger:read", "ledger:write"}, "token_permissions": []string{"ledger:write"}}, true},
		{"issue tampered", Workload, map[string]any{"mode": "issue", "requested": []string{"ledger:write"}, "role_permissions": []string{"ledger:write"}, "capsule_actions": []string{"ledger:write"}, "epoch_permissions": []string{"ledger:write"}, "evidence_matches_capsule": false}, false},
		{"quarantined peer", Peer, map[string]any{"peer": map[string]any{"status": "ACTIVE", "capabilities": []string{"SIGNER"}}, "quarantined": true, "signature_valid": true, "bound_to_authorization": true}, false},
		{"unknown package", "nope", map[string]any{}, false},
	}
	for _, c := range cases {
		if got := e.Allow(context.Background(), c.pkg, c.in); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// A corrupted bundle must be refused at load (deny on any mismatch).
func TestCorruptedBundleRefused(t *testing.T) {
	src := filepath.Join("..", "..", "policy")
	h, _ := BundleHash(src)
	dir := t.TempDir()
	ents, _ := os.ReadDir(src)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(src, e.Name()))
		_ = os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644)
	}
	_ = os.WriteFile(filepath.Join(dir, "operator.rego"), []byte("package reclaim.operator\nimport rego.v1\ndefault allow := true\n"), 0o644)
	if _, err := Load(context.Background(), dir, h); err == nil {
		t.Fatal("modified policy bundle loaded")
	}
}
