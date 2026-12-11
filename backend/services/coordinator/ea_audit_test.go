package coordinator

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/testenv"
)

// B9, Q6: every EA document version the coordinator loads is in the audit chain,
// with the document hash; a membership change is a MEMBERSHIP_CHANGED event.
func TestEADocumentChangesAudited(t *testing.T) {
	env := testenv.New(t)
	c, err := New(Options{Bundle: env.Get, Allow: func(string, any) bool { return true }, AuditKey: env.Audit, StateDir: filepath.Join(t.TempDir(), "c"), Peers: &client{}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	last := func() (string, map[string]any) {
		c.mu.Lock()
		defer c.mu.Unlock()
		e := c.st.Events[len(c.st.Events)-1]
		var p map[string]any
		_ = json.Unmarshal(e.Payload, &p)
		return e.Type, p
	}
	c.mu.Lock()
	c.auditEAChangesLocked()
	c.mu.Unlock()
	if typ, _ := last(); typ != "EA_DOCUMENTS_LOADED" {
		t.Fatalf("first load recorded as %s", typ)
	}
	env.Bundle.Manifest.Version = 2
	env.Bundle.Manifest.Peers[4].Status = "REVOKED"
	c.mu.Lock()
	c.auditEAChangesLocked()
	n := len(c.st.Events)
	c.auditEAChangesLocked() // no change: nothing new
	if len(c.st.Events) != n {
		c.mu.Unlock()
		t.Fatal("unchanged documents audited again")
	}
	c.mu.Unlock()
	typ, p := last()
	if typ != "MEMBERSHIP_CHANGED" || p["to_version"] != float64(2) || p["document_hash"] != proto.Hash(env.Bundle.Manifest) {
		t.Fatalf("membership change recorded as %s %v", typ, p)
	}
}
