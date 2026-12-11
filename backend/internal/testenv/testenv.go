// Package testenv builds a complete, really-signed EA bundle in memory for tests
// (keys from crypto/rand; nothing derived from public labels). Imported only by
// _test.go files; never by a binary.
package testenv

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
)

type Env struct {
	Bundle    *ea.Bundle
	EAKey     ed25519.PrivateKey
	PeerKeys  map[string]ed25519.PrivateKey
	OpKeys    map[string]ed25519.PrivateKey
	Audit     ed25519.PrivateKey
	Receipt   ed25519.PrivateKey
	IAM       ed25519.PrivateKey
	Assertion ed25519.PrivateKey
	Capsule   ea.Capsule
	Now       time.Time
}

func key(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := sig.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// New builds 5 peers, operators alice (RecoveryOperator), bob (RecoveryApprover),
// carol (SecurityAnalyst), dave (Auditor, no key), and one valid capsule.
func New(t testing.TB) *Env {
	e := &Env{PeerKeys: map[string]ed25519.PrivateKey{}, OpKeys: map[string]ed25519.PrivateKey{}, Now: time.Now().UTC().Truncate(time.Second)}
	_, e.EAKey = key(t)
	b := &ea.Bundle{EAPub: e.EAKey.Public().(ed25519.PublicKey)}
	b.Manifest = ea.Manifest{Version: 1, IssuedAt: proto.FormatTime(e.Now), Threshold: 3}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("peer-%d", i)
		pub, priv := key(t)
		e.PeerKeys[id] = priv
		b.Manifest.Peers = append(b.Manifest.Peers, ea.PeerEntry{ID: id, PublicKey: sig.EncodePublic(pub), Libp2pID: "lp-" + id,
			Capabilities: []string{ea.CapWitness, ea.CapSigner}, Status: ea.StatusActive})
	}
	pw := ea.PasswordVerifier{Salt: "c2FsdHNhbHRzYWx0c2FsdA", Iterations: 100_000, Hash: "x"}
	add := func(id string, roles []string, withKey bool) {
		o := ea.Operator{ID: id, DisplayName: id, Roles: roles, Password: pw, Status: ea.StatusActive}
		if withKey {
			pub, priv := key(t)
			e.OpKeys[id] = priv
			o.SigningPublicKey = sig.EncodePublic(pub)
		}
		b.Directory.Operators = append(b.Directory.Operators, o)
	}
	add("alice", []string{ea.RoleRecoveryOperator}, true)
	add("bob", []string{ea.RoleRecoveryApprover}, true)
	add("carol", []string{ea.RoleSecurityAnalyst}, true)
	add("dave", []string{ea.RoleAuditor}, false)
	b.Directory.Version = 1
	if err := b.Directory.Validate(); err != nil {
		t.Fatal(err)
	}
	var auditPub, recPub, iamPub, asPub ed25519.PublicKey
	auditPub, e.Audit = key(t)
	recPub, e.Receipt = key(t)
	iamPub, e.IAM = key(t)
	asPub, e.Assertion = key(t)
	b.Trust = ea.TrustConfig{Version: 1, NormalIAMKeys: []ea.IAMKey{{Kid: "normal-iam-1", PublicKey: sig.EncodePublic(iamPub)}},
		LedgerReceiptKey: sig.EncodePublic(recPub), AuditPublicKey: sig.EncodePublic(auditPub), GatewayAssertionKey: sig.EncodePublic(asPub),
		PolicyBundleHash: "test", MaxEpochLifetimeSec: 600, MaxCredentialTTLSec: 120, ClockSkewSec: 30, ResourceNames: []string{"ledger"},
		Workloads: map[string]ea.Workload{"PaymentService": {Identity: "payment-api", Permissions: []string{"ledger:read", "ledger:write"}},
			"ReadOnlyService": {Identity: "reporting-api", Permissions: []string{"ledger:read"}}}}
	c := ea.Capsule{Version: 1, Workload: "payment-api", ImageDigest: "sha256:aa", ConfigHash: "sha256:bb", BuiltAt: proto.FormatTime(e.Now),
		ValidUntil: proto.FormatTime(e.Now.Add(24 * time.Hour)), AllowedActions: []string{"ledger:read", "ledger:write"}}
	c.CapsuleHash = c.ComputeHash()
	b.Capsules = []ea.Capsule{c}
	e.Capsule = c
	e.Bundle = b
	return e
}

func (e *Env) Get() *ea.Bundle { return e.Bundle }

// Declare returns alice's signed recovery declaration.
func (e *Env) Declare(t testing.TB, at time.Time) proto.Signed[proto.Declaration] {
	d := proto.Declaration{IncidentID: fmt.Sprintf("INC-%d", at.UnixNano()), IncidentType: proto.IncidentRecovery, Summary: "test", Initiator: "alice",
		EvidenceHashes: []string{}, RequestsRecovery: true, CapsuleHash: e.Capsule.CapsuleHash,
		Scope:               &proto.Scope{Workloads: []string{"payment-api"}, Resources: []string{"ledger"}, Permissions: []string{"ledger:write"}},
		MaxCredentialTTLSec: 120, EpochLifetimeSec: 600, CreatedAt: proto.FormatTime(at), ExpiresAt: proto.FormatTime(at.Add(15 * time.Minute))}
	return proto.Signed[proto.Declaration]{Payload: d, Sig: e.SignOp(t, "alice", sig.OpDeclaration, d)}
}

func (e *Env) SignOp(t testing.TB, op string, d sig.Domain, payload any) proto.OperatorSignature {
	s, err := proto.SignOperator(e.OpKeys[op], op, d, payload)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Approve returns approver's signed approval for d.
func (e *Env) Approve(t testing.TB, d proto.Signed[proto.Declaration], approver string, at time.Time, epoch string) proto.Signed[proto.Approval] {
	a := proto.Approval{IncidentID: d.Payload.IncidentID, DeclarationHash: proto.Hash(d.Payload), EpochID: epoch, CapsuleHash: d.Payload.CapsuleHash,
		Scope: *d.Payload.Scope, Initiator: d.Payload.Initiator, Approver: approver, CreatedAt: proto.FormatTime(at), ExpiresAt: proto.FormatTime(at.Add(10 * time.Minute))}
	return proto.Signed[proto.Approval]{Payload: a, Sig: e.SignOp(t, approver, sig.OpApproval, a)}
}

// Proposal builds a fully signed proposal (alice declares, bob approves).
func (e *Env) Proposal(t testing.TB, at time.Time, epoch string) (proto.Proposal, ed25519.PrivateKey) {
	d := e.Declare(t, at)
	a := e.Approve(t, d, "bob", at, epoch)
	ipub, ipriv := key(t)
	auth := proto.Authorization{EpochID: epoch, IncidentID: d.Payload.IncidentID, DeclarationHash: proto.Hash(d.Payload), ApprovalHash: proto.Hash(a.Payload),
		TrustSnapshotHash: a.Payload.CapsuleHash, Workloads: a.Payload.Scope.Workloads, Resources: a.Payload.Scope.Resources, Permissions: a.Payload.Scope.Permissions,
		MaxCredentialTTLSec: 120, CreatedAt: proto.FormatTime(at), ExpiresAt: a.Payload.ExpiresAt, IssuerPublicKey: sig.EncodePublic(ipub), MembershipVersion: 1}
	return proto.Proposal{Authorization: auth, Declaration: d, Approval: a}, ipriv
}

func (e *Env) Vote(t testing.TB, a proto.Authorization, peer string, at time.Time) proto.SignedVote {
	v := verify.VoteFor(a, peer, at)
	s, err := sig.Sign(e.PeerKeys[peer], sig.PeerEpochVote, v)
	if err != nil {
		t.Fatal(err)
	}
	return proto.SignedVote{Vote: v, Signature: s}
}

// Bundle returns a proposal with votes from the given peers.
func (e *Env) BundleWith(t testing.TB, p proto.Proposal, peers ...string) proto.Bundle {
	b := proto.Bundle{Authorization: p.Authorization, Declaration: p.Declaration, Approval: p.Approval}
	for _, id := range peers {
		b.Votes = append(b.Votes, e.Vote(t, p.Authorization, id, e.Now))
	}
	return b
}

// OperatorER returns an operator-signed epoch revocation.
func (e *Env) OperatorER(t testing.TB, a proto.Authorization, revoker string) proto.ER {
	r := proto.EpochRevocation{EpochID: a.EpochID, AuthorizationHash: a.Hash(), IncidentID: a.IncidentID, Reason: "test", Revoker: revoker,
		CreatedAt: proto.FormatTime(e.Now), ExpiresAt: proto.FormatTime(e.Now.Add(5 * time.Minute))}
	sr := proto.Signed[proto.EpochRevocation]{Payload: r, Sig: e.SignOp(t, revoker, sig.OpEpochRevocation, r)}
	return proto.ER{EpochID: a.EpochID, AuthorizationHash: a.Hash(), Source: proto.ERSourceOperator, Reason: "test", Operator: &sr}
}

// Identities is every certificate identity `reclaim init` issues, plus an
// unregistered one.
var Identities = []string{"coordinator", "gateway", "peer-1", "peer-2", "peer-3", "peer-4", "peer-5",
	"ledger-service", "payment-api", "normal-iam", "reporting-api", "monitor", "audit-verifier", "stranger"}

// RouteMatrix (checklist C3) checks that h's registered routes and allowed
// identities equal want exactly, then sends a request to every route as every
// identity (and anonymously) and checks that the router answers 401 for no
// certificate, 403 for every identity not allowed, and passes allowed ones on.
func RouteMatrix(t *testing.T, h http.Handler, want map[string][]string) {
	t.Helper()
	r, ok := h.(*httpx.Router)
	if !ok {
		t.Fatalf("handler is %T, not *httpx.Router", h)
	}
	got := r.Routes()
	norm := func(m map[string][]string) map[string]string {
		o := map[string]string{}
		for k, v := range m {
			c := append([]string(nil), v...)
			sort.Strings(c)
			o[k] = strings.Join(c, ",")
		}
		return o
	}
	g, w := norm(got), norm(want)
	for k, v := range w {
		if g[k] != v {
			t.Errorf("route %q: allowed [%s], want [%s]", k, g[k], v)
		}
	}
	for k := range g {
		if _, ok := w[k]; !ok {
			t.Errorf("unexpected route %q for [%s]", k, g[k])
		}
	}
	allowedFor := func(list []string, id string) bool {
		for _, a := range list {
			if a == id || (strings.HasSuffix(a, "*") && strings.HasPrefix(id, strings.TrimSuffix(a, "*"))) {
				return true
			}
		}
		return false
	}
	for pattern, allowed := range got {
		method, path, _ := strings.Cut(pattern, " ")
		path = regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "x")
		// anonymous
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s anonymous: %d, want 401", pattern, rec.Code)
		}
		for _, id := range Identities {
			req := httptest.NewRequest(method, path, strings.NewReader("{}"))
			cert := &x509.Certificate{Subject: pkix.Name{CommonName: id}}
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}, PeerCertificates: []*x509.Certificate{cert}}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			denied := rec.Code == http.StatusForbidden && strings.TrimSpace(rec.Body.String()) == `{"error":"forbidden"}`
			if allowedFor(allowed, id) == denied {
				t.Errorf("%s as %s: status %d (allowed=%v)", pattern, id, rec.Code, allowedFor(allowed, id))
			}
		}
	}
	// Unknown routes: default deny for every identity.
	for _, id := range Identities {
		req := httptest.NewRequest("GET", "/no/such/route", nil)
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: id}}
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("unknown route as %s: %d", id, rec.Code)
		}
	}
}
