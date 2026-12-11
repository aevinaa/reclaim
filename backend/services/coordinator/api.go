package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/audit"
	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/lifecycle"
	"github.com/phoenixmesh/phoenixmesh/internal/pki"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// roleLikeKeys are fields a compromised gateway might inject (R6: ignored and logged).
var roleLikeKeys = []string{"roles", "role", "permissions", "scopes", "groups", "is_admin", "admin"}

// VerifyAssertion implements the five checks of §6.4 and returns the operator ID.
func (c *Coordinator) VerifyAssertion(r *http.Request, body []byte) (string, error) {
	if httpx.Caller(r) != "gateway" {
		return "", errors.New("operator routes accept only the gateway identity")
	}
	sa, raw, err := proto.DecodeAssertion(r.Header.Get(proto.AssertionHeader))
	if err != nil {
		return "", err
	}
	anomaly := []string{}
	for _, scope := range []map[string]any{raw, asMap(raw["assertion"])} {
		for _, k := range roleLikeKeys {
			if _, ok := scope[k]; ok {
				anomaly = append(anomaly, k)
			}
		}
	}
	b := c.bundle()
	pub, err := sig.DecodePublic(b.Trust.GatewayAssertionKey)
	if err != nil {
		return "", errors.New("gateway assertion key not configured in the trust config")
	}
	a := sa.Assertion
	if err := sig.Verify(pub, sig.GatewayAssertion, a, sa.Signature); err != nil {
		return "", fmt.Errorf("assertion signature: %w", err)
	}
	now := c.o.Now()
	iat, err1 := proto.ParseTime(a.IssuedAt)
	exp, err2 := proto.ParseTime(a.ExpiresAt)
	if err1 != nil || err2 != nil || exp.Sub(iat) > 30*time.Second || !now.Before(exp) || iat.After(now.Add(30*time.Second)) {
		return "", errors.New("assertion expired or lifetime > 30 s")
	}
	if a.RequestMethod != r.Method || a.RequestPath != r.URL.RequestURI() || a.RequestBodyHash != proto.BodyHash(body) {
		return "", errors.New("assertion is not bound to this request")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, seen := c.st.Nonces[a.Nonce]; seen || len(a.Nonce) < 16 {
		return "", errors.New("assertion nonce replayed")
	}
	if err := c.commitLocked("nonce", map[string]any{"n": a.Nonce, "e": exp.Unix()}); err != nil {
		return "", err
	}
	if _, _, err := b.Directory.ActiveOperator(a.OperatorID); err != nil {
		if o, ok := b.Directory.Find(a.OperatorID); !ok || o.Status != ea.StatusActive {
			return "", fmt.Errorf("operator %s is not ACTIVE in the EA directory", a.OperatorID)
		}
	}
	if len(anomaly) > 0 {
		c.auditLocked("GATEWAY_ASSERTION_ANOMALY", "gateway", false, map[string]any{"operator_id": a.OperatorID, "ignored_fields": anomaly,
			"note": "role-like fields are ignored; roles come only from the EA directory (R6)"})
	}
	return a.OperatorID, nil
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

// operatorRoute wraps a gateway route: assertion checks, then operator.rego for required permissions.
func (c *Coordinator) operatorRoute(required []string, h func(w http.ResponseWriter, r *http.Request, op string, body []byte)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		op, err := c.VerifyAssertion(r, body)
		if err != nil {
			c.mu.Lock()
			c.auditLocked("GATEWAY_ASSERTION_REJECTED", "gateway", false, map[string]any{"route": r.Method + " " + r.URL.Path, "reason": err.Error()})
			c.mu.Unlock()
			httpx.Error(w, http.StatusForbidden, err)
			return
		}
		if len(required) > 0 {
			c.mu.Lock()
			err = c.operatorAllowedLocked(op, required, "")
			c.mu.Unlock()
			if err != nil {
				httpx.Error(w, http.StatusForbidden, err)
				return
			}
		}
		h(w, r, op, body)
	}
}

func writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrForbidden):
		httpx.Error(w, http.StatusForbidden, err)
	default:
		httpx.Error(w, http.StatusConflict, err)
	}
}

// Router exposes the coordinator's mTLS API (§16.2).
func (c *Coordinator) Router() http.Handler {
	r := httpx.NewRouter()
	r.OnDeny = c.NoteDenial
	gw := []string{"gateway"}
	view := func(perm string, f func(op string, r *http.Request) (any, error)) http.HandlerFunc {
		return c.operatorRoute([]string{perm}, func(w http.ResponseWriter, req *http.Request, op string, _ []byte) {
			v, err := f(op, req)
			if err != nil {
				writeErr(w, err)
				return
			}
			httpx.JSON(w, http.StatusOK, v)
		})
	}
	r.Handle("GET /v2/state", gw, view("incident:view", func(string, *http.Request) (any, error) { return c.StateView(), nil }))
	r.Handle("GET /v2/incidents", gw, view("incident:view", func(string, *http.Request) (any, error) { return c.Incidents(), nil }))
	r.Handle("GET /v2/incidents/{id}", gw, view("incident:view", func(_ string, req *http.Request) (any, error) { return c.Incident(req.PathValue("id")) }))
	r.Handle("GET /v2/epochs/{id}", gw, view("incident:view", func(_ string, req *http.Request) (any, error) { return c.EpochView(req.PathValue("id")) }))
	r.Handle("GET /v2/peers", gw, view("peer:view", func(string, *http.Request) (any, error) { return c.PeersView(), nil }))
	r.Handle("GET /v2/capsule", gw, view("incident:view", func(string, *http.Request) (any, error) { return c.CapsuleView(), nil }))
	r.Handle("GET /v2/revocations", gw, view("incident:view", func(string, *http.Request) (any, error) { return c.Revocations(), nil }))
	r.Handle("GET /v2/revocations/{hash}", gw, view("incident:view", func(_ string, req *http.Request) (any, error) { return c.Revocation(req.PathValue("hash")) }))
	r.Handle("GET /v2/issuers", gw, view("incident:view", func(string, *http.Request) (any, error) { return c.Issuers(), nil }))
	r.Handle("GET /v2/audit", gw, view("audit:read", func(_ string, req *http.Request) (any, error) {
		off, _ := strconv.Atoi(req.URL.Query().Get("offset"))
		lim, _ := strconv.Atoi(req.URL.Query().Get("limit"))
		return c.AuditPage(off, lim), nil
	}))
	r.Handle("GET /v2/audit/checkpoints", gw, view("audit:read", func(string, *http.Request) (any, error) { return c.CheckpointsView(), nil }))
	r.Handle("GET /v2/audit/export", gw, view("audit:read", func(string, *http.Request) (any, error) { return c.Export(), nil }))
	r.Handle("POST /v2/audit/verify", gw, view("audit:verify", func(_ string, req *http.Request) (any, error) { return c.VerifyAudit(req.Context()), nil }))

	r.Handle("POST /v2/sign-requests", gw, c.operatorRoute(nil, func(w http.ResponseWriter, req *http.Request, op string, body []byte) {
		var in struct {
			Action     string        `json:"action"`
			Parameters PrepareParams `json:"parameters"`
		}
		if err := decodeStrict(body, &in); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		p, err := c.Prepare(op, in.Action, in.Parameters)
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.JSON(w, http.StatusOK, p)
	}))
	submit := func(action string, required []string) http.HandlerFunc {
		return c.operatorRoute(required, func(w http.ResponseWriter, req *http.Request, op string, body []byte) {
			var in struct {
				RequestHash    string `json:"signing_request_hash"`
				SignatureBlock string `json:"signature_block"`
			}
			if err := decodeStrict(body, &in); err != nil {
				httpx.Error(w, http.StatusBadRequest, err)
				return
			}
			out, err := c.Submit(req.Context(), op, action, in.RequestHash, in.SignatureBlock)
			if err != nil {
				writeErr(w, err)
				return
			}
			if t, ok := out.(*RevTrack); ok {
				c.mu.Lock()
				rs := c.revStatusLocked(t)
				c.mu.Unlock()
				httpx.JSON(w, http.StatusOK, rs)
				return
			}
			httpx.JSON(w, http.StatusOK, out)
		})
	}
	r.Handle("POST /v2/incidents", gw, submit(ActDeclare, []string{"incident:declare"}))
	r.Handle("POST /v2/incidents/{id}/approve", gw, submit(ActApprove, []string{"recovery:approve"}))
	r.Handle("POST /v2/incidents/{id}/reject", gw, submit(ActReject, []string{"recovery:approve"}))
	r.Handle("POST /v2/epochs/{id}/revoke", gw, submit(ActRevoke, []string{"recovery:revoke"}))
	r.Handle("POST /v2/issuers/{kid}/compromise", gw, submit(ActIssuer, []string{"issuer:declare-compromise"}))
	r.Handle("POST /v2/lab/{scenario}", gw, c.operatorRoute([]string{"simulation:run"}, func(w http.ResponseWriter, req *http.Request, op string, _ []byte) {
		if !c.o.Lab {
			http.NotFound(w, req)
			return
		}
		res, err := c.RunLab(req.Context(), op, req.PathValue("scenario"))
		if err != nil {
			httpx.Error(w, http.StatusConflict, err)
			return
		}
		httpx.JSON(w, http.StatusOK, res)
	}))
	r.Handle("GET /v2/events", gw, c.operatorRoute([]string{"audit:read"}, func(w http.ResponseWriter, req *http.Request, _ string, _ []byte) { c.SSE(w, req) }))

	// Peers.
	peers := []string{"peer-*"}
	r.Handle("POST /v2/peer/heartbeat", peers, func(w http.ResponseWriter, req *http.Request) {
		var hb Heartbeat
		if err := httpx.Decode(req, &hb); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		if err := c.Heartbeat(httpx.Caller(req), hb); err != nil {
			httpx.Error(w, http.StatusForbidden, err)
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Handle("POST /v2/peer/vote", peers, func(w http.ResponseWriter, req *http.Request) {
		var v proto.SignedVote
		if err := httpx.Decode(req, &v); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		if v.Vote.PeerID != httpx.Caller(req) {
			httpx.Error(w, http.StatusForbidden, errors.New("vote identity mismatch"))
			return
		}
		c.mu.Lock()
		if in := c.incidentByEpochLocked(v.Vote.EpochID); in != nil {
			c.addVoteLocked(in, v)
		}
		c.mu.Unlock()
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "recorded"})
	})
	r.Handle("GET /v2/audit/segment", peers, func(w http.ResponseWriter, req *http.Request) {
		from, _ := strconv.ParseInt(req.URL.Query().Get("from"), 10, 64)
		to, _ := strconv.ParseInt(req.URL.Query().Get("to"), 10, 64)
		seg, err := c.Segment(from, to)
		if err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		httpx.JSON(w, http.StatusOK, seg)
	})
	// Workloads.
	r.Handle("POST /v2/credentials", []string{"payment-api"}, func(w http.ResponseWriter, req *http.Request) {
		var in CredentialRequest
		if err := httpx.Decode(req, &in); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		_, cert, _ := pki.PeerIdentity(req.TLS)
		resp, err := c.Credentials(httpx.Caller(req), &pkiCert{Thumbprint: pki.Thumbprint(cert)}, in)
		if err != nil {
			writeErr(w, err)
			return
		}
		httpx.JSON(w, http.StatusOK, resp)
	})
	// Ledger.
	r.Handle("GET /v2/epochs/{id}/bundle", []string{"ledger-service"}, func(w http.ResponseWriter, req *http.Request) {
		bd, err := c.Bundle(req.PathValue("id"))
		if err != nil {
			httpx.Error(w, http.StatusNotFound, err)
			return
		}
		httpx.JSON(w, http.StatusOK, bd)
	})
	r.Handle("GET /metrics", []string{"monitor"}, func(w http.ResponseWriter, req *http.Request) { c.Metrics(w) })
	r.Handle("GET /healthz", []string{"*"}, func(w http.ResponseWriter, req *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return r
}

// SSE streams change notifications; the console refetches the affected views.
func (c *Coordinator) SSE(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		httpx.Error(w, http.StatusInternalServerError, errors.New("streaming unsupported"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	ch := c.subscribe()
	defer c.unsubscribe(ch)
	fmt.Fprintf(w, "event: hello\ndata: {\"server_time\":%q}\n\n", proto.FormatTime(c.o.Now()))
	fl.Flush()
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			fmt.Fprintf(w, "event: change\ndata: %s\n\n", b)
			fl.Flush()
		case <-t.C:
			fmt.Fprintf(w, "event: ping\ndata: {\"server_time\":%q}\n\n", proto.FormatTime(c.o.Now()))
			fl.Flush()
		}
	}
}

// ---------------- views ----------------

type PeerView struct {
	ID              string   `json:"id"`
	State           string   `json:"state"` // LIVE | SUSPECT | OFFLINE | QUARANTINED | REVOKED
	Status          string   `json:"membership_status"`
	Capabilities    []string `json:"capabilities"`
	Libp2pID        string   `json:"libp2p_id"`
	Fingerprint     string   `json:"key_fingerprint"`
	Reachable       bool     `json:"reachable"`
	LastChallenge   string   `json:"last_challenge_ok,omitempty"`
	LastError       string   `json:"last_error,omitempty"`
	Eligible        bool     `json:"eligible"`
	Quarantined     bool     `json:"quarantined"`
	QuarantineProof string   `json:"quarantine_proof,omitempty"`
	VerifiedLinks   []string `json:"verified_links"`
	MutualLinks     []string `json:"mutual_links"`
	Witnessed       bool     `json:"witnessed_current_capsule"`
	CheckpointSeq   int64    `json:"checkpoint_seq"`
	LabOffline      bool     `json:"lab_simulated_offline"`
	LabByzantine    bool     `json:"lab_byzantine"`
	NewerManifest   int64    `json:"newer_manifest_seen,omitempty"`
}

func (c *Coordinator) PeersView() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peersViewLocked()
}

func (c *Coordinator) peersViewLocked() map[string]any {
	b := c.bundle()
	now := c.o.Now()
	elig := map[string]bool{}
	for _, id := range c.eligibleLocked() {
		elig[id] = true
	}
	cap, _ := b.CurrentCapsule("payment-api", now)
	links := map[string]map[string]bool{}
	for id, l := range c.live {
		links[id] = map[string]bool{}
		if now.Sub(l.LastOK) <= 8*time.Second {
			for _, x := range l.Links {
				links[id][x] = true
			}
		}
	}
	var out []PeerView
	for _, p := range b.Manifest.Peers {
		pv := PeerView{ID: p.ID, Status: p.Status, Capabilities: p.Capabilities, Libp2pID: p.Libp2pID, Eligible: elig[p.ID], VerifiedLinks: []string{}, MutualLinks: []string{}}
		if k, err := sig.DecodePublic(p.PublicKey); err == nil {
			pv.Fingerprint = sig.Fingerprint(k)
		}
		if q, ok := c.st.Quarantine[p.ID]; ok {
			pv.Quarantined, pv.QuarantineProof = true, q.Hash()
		}
		if l := c.live[p.ID]; l != nil {
			pv.Reachable = now.Sub(l.LastOK) <= 8*time.Second
			if !l.LastOK.IsZero() {
				pv.LastChallenge = proto.FormatTime(l.LastOK)
			}
			pv.LastError, pv.CheckpointSeq, pv.LabOffline, pv.LabByzantine, pv.NewerManifest = l.LastErr, l.CheckpointSeq, l.LabOffline, l.LabByz, l.NewerManifest
			if pv.Reachable {
				pv.VerifiedLinks = append(pv.VerifiedLinks, l.Links...)
			}
		}
		for x := range links[p.ID] {
			if links[x][p.ID] {
				pv.MutualLinks = append(pv.MutualLinks, x) // a link is shown only when both sides report signed gossip (I6)
			}
		}
		sort.Strings(pv.MutualLinks)
		_, pv.Witnessed = c.st.Witnesses[cap.CapsuleHash][p.ID]
		pv.State = peerState(p.Status, pv.Quarantined, pv.Reachable, c.live[p.ID])
		out = append(out, pv)
	}
	return map[string]any{"server_time": proto.FormatTime(now), "membership_version": b.Manifest.Version, "threshold": ea.Threshold,
		"eligible": len(elig), "safe_mode": len(elig) < ea.Threshold, "peers": out}
}

type IncidentView struct {
	*Incident
	DeclarationHash   string      `json:"declaration_hash"`
	AuthorizationHash string      `json:"authorization_hash,omitempty"`
	Signers           []string    `json:"signers"`
	Revocations       []RevStatus `json:"revocations"`
	ExpiresAt         string      `json:"expires_at,omitempty"`
}

func (c *Coordinator) incidentViewLocked(in *Incident) IncidentView {
	cp := *in // snapshot under the lock: views are encoded after it is released
	cp.Votes = make(map[string]proto.SignedVote, len(in.Votes))
	for k, x := range in.Votes {
		cp.Votes[k] = x
	}
	cp.VoteErrors = make(map[string]string, len(in.VoteErrors))
	for k, x := range in.VoteErrors {
		cp.VoteErrors[k] = x
	}
	cp.History = append([]Transition(nil), in.History...)
	in = &cp
	v := IncidentView{Incident: in, DeclarationHash: proto.Hash(in.Declaration.Payload), Signers: []string{}, Revocations: []RevStatus{}}
	if in.Authorization != nil {
		v.AuthorizationHash = in.Authorization.Hash()
		v.ExpiresAt = in.Authorization.ExpiresAt
		for id := range in.Votes {
			v.Signers = append(v.Signers, id)
		}
		sort.Strings(v.Signers)
		for _, t := range c.st.Tracks {
			if t.EpochID == in.EpochID && in.EpochID != "" {
				v.Revocations = append(v.Revocations, c.revStatusLocked(t))
			}
		}
	}
	return v
}

func (c *Coordinator) Incidents() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []IncidentView{}
	for _, in := range c.sortedIncidentsLocked() {
		out = append(out, c.incidentViewLocked(in))
	}
	return map[string]any{"server_time": proto.FormatTime(c.o.Now()), "incidents": out}
}

func (c *Coordinator) Incident(id string) (IncidentView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	in := c.st.Incidents[id]
	if in == nil {
		return IncidentView{}, errors.New("no such incident")
	}
	return c.incidentViewLocked(in), nil
}

func (c *Coordinator) EpochView(id string) (IncidentView, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	in := c.incidentByEpochLocked(id)
	if in == nil {
		return IncidentView{}, errors.New("no such epoch")
	}
	return c.incidentViewLocked(in), nil
}

func (c *Coordinator) CapsuleView() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.bundle()
	now := c.o.Now()
	var caps []map[string]any
	for _, cp := range b.Capsules {
		trusted, ws := c.capsuleTrustedLocked(cp.CapsuleHash)
		verr := ""
		if err := cp.Valid(now); err != nil {
			verr = err.Error()
		}
		caps = append(caps, map[string]any{"capsule": cp, "trusted": trusted, "witnessed_by": ws, "invalid_reason": verr,
			"note": "Digests are reported by the workload and matched against EA provenance; this is not hardware attestation."})
	}
	return map[string]any{"server_time": proto.FormatTime(now), "capsules": caps, "policy_bundle_hash": b.Trust.PolicyBundleHash}
}

func (c *Coordinator) Revocations() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []RevStatus{}
	for _, t := range c.st.Tracks {
		out = append(out, c.revStatusLocked(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return map[string]any{"server_time": proto.FormatTime(c.o.Now()), "revocations": out}
}

func (c *Coordinator) Revocation(h string) (RevStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.st.Tracks[h]
	if t == nil {
		return RevStatus{}, errors.New("no such revocation")
	}
	return c.revStatusLocked(t), nil
}

func (c *Coordinator) Issuers() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.bundle()
	var out []map[string]any
	for _, k := range b.Trust.NormalIAMKeys {
		entry := map[string]any{"kid": k.Kid, "not_before": k.NotBefore, "retired": k.Retired, "distrust": nil}
		for _, t := range c.st.Tracks {
			if t.Kind == "issuer-compromise" && t.Kid == k.Kid {
				entry["distrust"] = c.revStatusLocked(t)
			}
		}
		out = append(out, entry)
	}
	return map[string]any{"server_time": proto.FormatTime(c.o.Now()), "issuers": out}
}

func (c *Coordinator) StateView() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.bundle()
	pv := c.peersViewLocked()
	var active *IncidentView
	for _, in := range c.sortedIncidentsLocked() {
		if in.Authorization != nil && !lifecycle.Terminal(in.Status) {
			v := c.incidentViewLocked(in)
			active = &v
			break
		}
	}
	open := 0
	for _, in := range c.st.Incidents {
		if in.Status == lifecycle.Declared {
			open++
		}
	}
	var anchored int64
	if n := len(c.st.Checkpoints); n > 0 {
		for i := n - 1; i >= 0; i-- {
			if len(audit.AnchorSigners(b, c.st.Checkpoints[i])) >= ea.Threshold {
				anchored = c.st.Checkpoints[i].Checkpoint.Seq
				break
			}
		}
	}
	distrusted := []string{}
	for _, t := range c.st.Tracks {
		if t.Kind == "issuer-compromise" {
			distrusted = append(distrusted, t.Kid)
		}
	}
	recent := c.st.Events
	if len(recent) > 12 {
		recent = recent[len(recent)-12:]
	}
	var analyst any
	if c.o.Analyst != nil {
		analyst = c.o.Analyst.Report()
	}
	return map[string]any{
		"server_time": proto.FormatTime(c.o.Now()), "lab_mode": c.o.Lab, "safe_mode": pv["safe_mode"],
		"quorum":             map[string]any{"eligible": pv["eligible"], "threshold": ea.Threshold, "total": len(b.Manifest.Peers)},
		"membership_version": b.Manifest.Version, "directory_version": b.Directory.Version, "trust_version": b.Trust.Version,
		"policy_bundle_hash": b.Trust.PolicyBundleHash, "active_epoch": active, "open_declarations": open,
		"issuers_distrust_declared": distrusted, "audit": map[string]any{"events": len(c.st.Events), "anchored_seq": anchored},
		"recent_events": recent, "analyst": analyst,
	}
}

func (c *Coordinator) AuditPage(offset, limit int) map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.st.Events)
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	// newest first
	end := n - offset
	if end < 0 {
		end = 0
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	page := make([]audit.Event, 0, end-start)
	for i := end - 1; i >= start; i-- {
		page = append(page, c.st.Events[i])
	}
	return map[string]any{"server_time": proto.FormatTime(c.o.Now()), "total": n, "offset": offset, "events": page}
}

func (c *Coordinator) CheckpointsView() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	b := c.bundle()
	var out []map[string]any
	for i := len(c.st.Checkpoints) - 1; i >= 0 && len(out) < 50; i-- {
		cp := c.st.Checkpoints[i]
		out = append(out, map[string]any{"checkpoint": cp.Checkpoint, "anchored_by": audit.AnchorSigners(b, cp)})
	}
	return map[string]any{"server_time": proto.FormatTime(c.o.Now()), "checkpoints": out}
}

func (c *Coordinator) Export() audit.Export {
	c.mu.Lock()
	defer c.mu.Unlock()
	return audit.Export{Events: append([]audit.Event(nil), c.st.Events...), Checkpoints: append([]audit.AnchoredCheckpoint(nil), c.st.Checkpoints...), ExportedAt: proto.FormatTime(c.o.Now())}
}

func (c *Coordinator) Segment(from, to int64) ([]audit.Event, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := int64(len(c.st.Events))
	if from < 1 || to < from || to > n || to-from > 10000 {
		return nil, fmt.Errorf("invalid segment %d..%d (have %d)", from, to, n)
	}
	return append([]audit.Event(nil), c.st.Events[from-1:to]...), nil
}

// VerifyAudit checks the chain against checkpoints fetched from the peers themselves.
func (c *Coordinator) VerifyAudit(ctx context.Context) audit.Result {
	b := c.bundle()
	var anchors []audit.AnchoredCheckpoint
	for _, p := range b.Manifest.Peers {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		as, err := c.o.Peers.Anchors(cctx, p.ID)
		cancel()
		if err == nil {
			anchors = append(anchors, as...)
		}
	}
	merged := mergeAnchors(anchors)
	c.mu.Lock()
	events := append([]audit.Event(nil), c.st.Events...)
	c.mu.Unlock()
	pub, err := sig.DecodePublic(b.Trust.AuditPublicKey)
	if err != nil {
		return audit.Result{Status: audit.Invalid, Reasons: []string{"audit public key not in trust config"}}
	}
	res := audit.Verify(events, pub, b, merged)
	c.mu.Lock()
	c.auditLocked("AUDIT_VERIFIED", "coordinator", false, map[string]any{"status": res.Status, "anchored_seq": res.AnchoredSeq})
	c.mu.Unlock()
	return res
}

// mergeAnchors unions countersignatures for identical checkpoints gathered from different peers.
func mergeAnchors(in []audit.AnchoredCheckpoint) []audit.AnchoredCheckpoint {
	m := map[string]*audit.AnchoredCheckpoint{}
	for _, a := range in {
		h := a.Checkpoint.Hash()
		cur, ok := m[h]
		if !ok {
			x := audit.AnchoredCheckpoint{Checkpoint: a.Checkpoint}
			cur = &x
			m[h] = cur
		}
		have := map[string]bool{}
		for _, s := range cur.Sigs {
			have[s.Sig.PeerID] = true
		}
		for _, s := range a.Sigs {
			if !have[s.Sig.PeerID] {
				cur.Sigs = append(cur.Sigs, s)
				have[s.Sig.PeerID] = true
			}
		}
	}
	out := make([]audit.AnchoredCheckpoint, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	return out
}

// MergeAnchors is exported for `reclaim audit verify`.
func MergeAnchors(in []audit.AnchoredCheckpoint) []audit.AnchoredCheckpoint { return mergeAnchors(in) }

func (c *Coordinator) Metrics(w http.ResponseWriter) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "reclaim_coordinator_audit_events %d\n", len(c.st.Events))
	fmt.Fprintf(w, "reclaim_coordinator_incidents %d\n", len(c.st.Incidents))
	fmt.Fprintf(w, "reclaim_coordinator_eligible_peers %d\n", len(c.eligibleLocked()))
	fmt.Fprintf(w, "reclaim_coordinator_denied_requests_total %d\n", c.metrics["denied_requests"])
	counts := map[lifecycle.Status]int{}
	for _, in := range c.st.Incidents {
		counts[in.Status]++
	}
	for _, s := range lifecycle.All() {
		fmt.Fprintf(w, "reclaim_coordinator_incidents_by_status{status=%q} %d\n", strings.ToLower(string(s)), counts[s])
	}
}

// peerState: a peer that answers but whose evidence does not verify is SUSPECT —
// it is reachable and possibly lying, which is different from OFFLINE (J6).
// Neither is eligible to count towards a quorum.
func peerState(membership string, quarantined, reachable bool, l *peerLive) string {
	switch {
	case membership != ea.StatusActive:
		return "REVOKED"
	case quarantined:
		return "QUARANTINED"
	case l != nil && l.Unverified:
		return "SUSPECT"
	case reachable:
		return "LIVE"
	default:
		return "OFFLINE"
	}
}
