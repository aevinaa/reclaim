package coordinator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/phoenix/audit"
	"github.com/phoenixmesh/phoenixmesh/phoenix/capsule"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/identity"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
	"github.com/phoenixmesh/phoenixmesh/phoenix/quorum"
	"github.com/phoenixmesh/phoenixmesh/phoenix/recovery"
)

type Config struct {
	IAMURL, PaymentURL, OPAURL string
	PeerURLs                   map[string]string
	Threshold                  int
	EpochTTL, CredentialTTL    time.Duration
	RequireChallenges          bool
	AutoRecovery               bool
	OllamaURL, OllamaModel     string
	Members                    map[string]domain.Peer
	MemberKeys                 map[string]ed25519.PublicKey
	AuditPrivate               ed25519.PrivateKey
}
type State struct {
	mu                sync.RWMutex
	cfg               Config
	peers             map[string]domain.Peer
	memberKeys        map[string]ed25519.PublicKey
	guard             *protocol.ReplayGuard
	voteGuard         *protocol.ReplayGuard
	capsule           domain.TrustCapsule
	epoch             *domain.RecoveryEpoch
	collector         *quorum.Collector
	authorization     domain.EpochAuthorization
	authorizationHash string
	issuerPrivate     ed25519.PrivateKey
	iamStatus         string
	applicationStatus string
	securityLevel     string
	currentStep       int
	chain             *audit.Chain
	auditPublic       ed25519.PublicKey
	client            *http.Client
	subs              map[chan domain.AuditEvent]struct{}
	trust             map[string]TrustEvidence
	automation        Automation
	analyst           AnalystReport
	// endedEpochID names the last epoch discarded by an explicit demo reset,
	// so resource services can lift protections tied to that specific epoch.
	endedEpochID string
	// now is the clock for epoch lifecycle decisions (expiry, transitions,
	// credential lifetimes). It is time.Now outside tests. Peer liveness and
	// message replay windows deliberately keep using the wall clock.
	now func() time.Time
}

func New(cfg Config) *State {
	if cfg.Threshold == 0 {
		cfg.Threshold = 3
	}
	if cfg.EpochTTL == 0 {
		cfg.EpochTTL = 10 * time.Minute
	}
	if cfg.CredentialTTL == 0 {
		cfg.CredentialTTL = 60 * time.Second
	}
	peers, keys := membership.Demo()
	pub, priv := phoenixcrypto.DeterministicKey("audit-signer")
	if cfg.Members != nil && cfg.MemberKeys != nil {
		peers, keys = cfg.Members, cfg.MemberKeys
	}
	if cfg.AuditPrivate != nil {
		priv = cfg.AuditPrivate
		pub = priv.Public().(ed25519.PublicKey)
	}
	c := domain.TrustCapsule{CapsuleID: "capsule-payment-v1", Version: 1, CreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Environment: "demo", WorkloadID: "payment-api", ServiceName: "payment-api", ContainerImage: "phoenixmesh/payment-api:demo", ImageDigest: "sha256:demo-payment-v1", ConfigHash: "sha256:payment-config-v1", Dependencies: []string{"normal-iam", "ledger-service"}, AllowedResources: []string{"ledger-service"}, AllowedActions: []string{"ledger:write", "ledger:read"}, NormalIdentity: "spiffe://phoenix.local/normal/payment-api", RecoveryIdentity: "spiffe://phoenix.local/recovery/{epoch}/payment-api", PolicyBundleHash: phoenixcrypto.Hash([]byte("phoenix-demo-policy-v1")), RecoveryPriority: 1, MaximumEmergencyTTL: 60, Status: "PROPOSED"}
	h, _ := capsule.Hash(c)
	c.Hash = h
	s := &State{cfg: cfg, peers: peers, memberKeys: keys, guard: protocol.NewReplayGuard(45 * time.Second), voteGuard: protocol.NewReplayGuard(45 * time.Second), capsule: c, iamStatus: "HEALTHY", applicationStatus: "ONLINE", securityLevel: "SECURE", currentStep: 1, chain: audit.New(priv), auditPublic: pub, client: &http.Client{Timeout: 3 * time.Second}, subs: map[chan domain.AuditEvent]struct{}{}}
	s.now = time.Now
	s.trust = map[string]TrustEvidence{}
	s.automation = Automation{Enabled: cfg.AutoRecovery, Selected: []string{}}
	s.analyst = AnalystReport{Status: "DISABLED", Model: cfg.OllamaModel, Assessments: []Assessment{}}
	if cfg.OllamaURL != "" {
		s.analyst.Status = "WAITING"
	}
	s.append("SYSTEM_READY", "coordinator", map[string]any{"quorum": "3-of-5", "capsule_hash": h})
	return s
}
func (s *State) append(kind, actor string, payload map[string]any) {
	incident, epoch := "", ""
	if s.epoch != nil {
		incident = s.epoch.IncidentID
		epoch = s.epoch.EpochID
	}
	e := s.chain.Append(kind, actor, incident, epoch, payload)
	for ch := range s.subs {
		select {
		case ch <- e:
		default:
		}
	}
}
func (s *State) activePeersLocked() int {
	n := 0
	for _, p := range s.peers {
		if p.Status == domain.PeerVerified && time.Since(p.LastHeartbeat) < 8*time.Second {
			n++
		}
	}
	return n
}
func (s *State) refreshLocked() {
	for id, p := range s.peers {
		if p.Status == domain.PeerVerified && time.Since(p.LastHeartbeat) > 8*time.Second {
			p.Status = domain.PeerOffline
			s.peers[id] = p
		}
	}
	now := s.now()
	// Expiry is applied before the degrade/restore toggles so an expired epoch
	// is never offered an ACTIVE<->DEGRADED transition that must fail.
	if s.epoch != nil && recovery.Expired(s.epoch, now) && s.epoch.Status != domain.EpochRevoked && s.epoch.Status != domain.EpochExpired {
		s.epoch.Status = domain.EpochExpired
		s.issuerPrivate = nil
	}
	active := s.activePeersLocked()
	if active < s.cfg.Threshold {
		s.securityLevel = "SAFE_MODE"
		if s.epoch != nil && s.epoch.Status == domain.EpochActive {
			s.transitionLocked(domain.EpochDegraded, now)
		}
	} else if s.securityLevel == "SAFE_MODE" {
		s.securityLevel = "SECURE"
		if s.epoch != nil && s.epoch.Status == domain.EpochDegraded {
			s.transitionLocked(domain.EpochActive, now)
		}
	}
}

// transitionLocked applies a state transition to the current epoch and
// records any refusal in the audit chain instead of discarding it.
func (s *State) transitionLocked(next domain.EpochStatus, now time.Time) bool {
	from := s.epoch.Status
	if err := recovery.Transition(s.epoch, next, now); err != nil {
		s.append("EPOCH_TRANSITION_FAILED", "coordinator", map[string]any{"from": string(from), "to": string(next), "reason": err.Error()})
		return false
	}
	return true
}

func (s *State) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { httpx.JSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /api/state", s.getState)
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("POST /api/audit/verify", s.verifyAudit)
	mux.HandleFunc("POST /internal/peer-message", s.peerMessage)
	mux.HandleFunc("GET /api/epoch/authorization", s.epochAuthorization)
	mux.HandleFunc("POST /api/credentials", s.credentials)
	mux.HandleFunc("POST /api/recovery/declare", s.declare)
	mux.HandleFunc("POST /api/recovery/vote/{peerID}", s.vote)
	mux.HandleFunc("POST /api/actions/{action}", s.action)
	mux.HandleFunc("POST /api/autonomy/toggle", s.autonomy)
	mux.HandleFunc("POST /api/lab/equivocate/{peerID}", s.attackPeer)
	return httpx.CORS(mux)
}
func (s *State) metrics(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	votes := 0
	if s.collector != nil {
		votes = s.collector.Count()
	}
	active := 0
	recoveryDuration := 0.0
	if s.epoch != nil && (s.epoch.Status == domain.EpochActive || s.epoch.Status == domain.EpochDegraded) {
		active = 1
		recoveryDuration = time.Since(s.epoch.CreatedAt).Seconds()
	}
	quarantined := 0
	for _, p := range s.peers {
		if p.Status == domain.PeerQuarantined {
			quarantined++
		}
	}
	counts := map[string]int{}
	for _, e := range s.chain.Events() {
		counts[e.EventType]++
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "phoenix_peers_total %d\nphoenix_peers_verified %d\nphoenix_peers_quarantined %d\nphoenix_quorum_votes %d\nphoenix_epoch_active %d\nphoenix_credentials_issued %d\nphoenix_credentials_rejected %d\nphoenix_attestation_failures %d\nphoenix_replay_attempts %d\nphoenix_recovery_duration_seconds %.3f\n", len(s.peers), s.activePeersLocked(), quarantined, votes, active, counts["EMERGENCY_CREDENTIAL_ISSUED"], counts["CREDENTIAL_REJECTED"], counts["ATTESTATION_FAILED"], counts["REPLAY_ATTEMPT_REJECTED"], recoveryDuration)
}
func (s *State) publicStateLocked() map[string]any {
	s.refreshLocked()
	plist := make([]domain.Peer, 0, len(s.peers))
	for _, p := range s.peers {
		plist = append(plist, p)
	}
	sort.Slice(plist, func(i, j int) bool { return plist[i].ID < plist[j].ID })
	votes := 0
	if s.collector != nil {
		votes = s.collector.Count()
	}
	mesh := "DORMANT"
	if s.epoch != nil && (s.epoch.Status == domain.EpochActive || s.epoch.Status == domain.EpochDegraded) {
		mesh = "ACTIVE"
	}
	return map[string]any{"product": "PhoenixMesh", "primary_iam": s.iamStatus, "application_status": s.applicationStatus, "recovery_mesh": mesh, "security_level": s.securityLevel, "current_step": s.currentStep, "quorum": map[string]int{"votes": votes, "threshold": s.cfg.Threshold}, "peers": plist, "capsules": []domain.TrustCapsule{s.capsule}, "epoch": s.epoch, "events": tail(s.chain.Events(), 30), "metrics": map[string]any{"phoenix_peers_total": len(s.peers), "phoenix_peers_verified": s.activePeersLocked(), "phoenix_quorum_votes": votes, "phoenix_epoch_active": mesh == "ACTIVE"}}
}
func tail[T any](xs []T, n int) []T {
	if len(xs) > n {
		return xs[len(xs)-n:]
	}
	return xs
}

func (s *State) getState(w http.ResponseWriter, r *http.Request) {
	links, nodes := s.meshEvidence(r.Context())
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.publicStateLocked()
	state["mesh_links"] = links
	state["mesh_nodes"] = nodes
	state["trust_evidence"] = s.trust
	state["automation"] = s.automation
	state["analyst"] = s.analystReportLocked()
	state["runtime_mode"] = "LIVE PROTOTYPE"
	httpx.JSON(w, 200, state)
}

func (s *State) meshEvidence(ctx context.Context) ([]domain.MeshLink, []domain.MeshNodeEvidence) {
	type result struct {
		status struct {
			PeerID        string   `json:"peer_id"`
			Libp2pPeerID  string   `json:"libp2p_peer_id"`
			Transport     string   `json:"transport"`
			ListenAddrs   []string `json:"listen_addresses"`
			VerifiedPeers []string `json:"verified_peers"`
		}
	}
	ch := make(chan result, len(s.cfg.PeerURLs))
	for _, url := range s.cfg.PeerURLs {
		go func(url string) {
			var out result
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url+"/mesh/status", nil)
			resp, err := s.client.Do(req)
			if err == nil {
				_ = json.NewDecoder(resp.Body).Decode(&out.status)
				resp.Body.Close()
			}
			ch <- out
		}(url)
	}
	pairs := map[string]domain.MeshLink{}
	nodes := []domain.MeshNodeEvidence{}
	for range s.cfg.PeerURLs {
		r := <-ch
		if r.status.PeerID == "" {
			continue
		}
		nodes = append(nodes, domain.MeshNodeEvidence{PeerID: r.status.PeerID, Libp2pPeerID: r.status.Libp2pPeerID, ListenAddrs: r.status.ListenAddrs})
		for _, other := range r.status.VerifiedPeers {
			a, b := r.status.PeerID, other
			if a > b {
				a, b = b, a
			}
			key := a + "|" + b
			pairs[key] = domain.MeshLink{Source: a, Target: b, Transport: r.status.Transport, Verified: true}
		}
	}
	links := make([]domain.MeshLink, 0, len(pairs))
	for _, link := range pairs {
		links = append(links, link)
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].Source == links[j].Source {
			return links[i].Target < links[j].Target
		}
		return links[i].Source < links[j].Source
	})
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].PeerID < nodes[j].PeerID })
	return links, nodes
}
func (s *State) getAudit(w http.ResponseWriter, r *http.Request) {
	httpx.JSON(w, 200, map[string]any{"events": s.chain.Events(), "public_key": phoenixcrypto.EncodePublic(s.auditPublic)})
}
func (s *State) verifyAudit(w http.ResponseWriter, r *http.Request) {
	events := s.chain.Events()
	if err := audit.Verify(events, s.auditPublic); err != nil {
		httpx.JSON(w, 409, map[string]any{"valid": false, "message": err.Error()})
		return
	}
	httpx.JSON(w, 200, map[string]any{"valid": true, "message": "AUDIT CHAIN VALID", "events": len(events)})
}
func (s *State) events(w http.ResponseWriter, r *http.Request) {
	f, ok := w.(http.Flusher)
	if !ok {
		httpx.Error(w, 500, errors.New("stream unsupported"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch := make(chan domain.AuditEvent, 16)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.subs, ch); s.mu.Unlock() }()
	for {
		select {
		case <-r.Context().Done():
			return
		case e := <-ch:
			b, _ := json.Marshal(e)
			fmt.Fprintf(w, "event: security\ndata: %s\n\n", b)
			f.Flush()
		case <-time.After(15 * time.Second):
			fmt.Fprint(w, ": heartbeat\n\n")
			f.Flush()
		}
	}
}

func (s *State) peerMessage(w http.ResponseWriter, r *http.Request) {
	var m domain.SignedMessage
	if err := httpx.Decode(r, &m); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if err := s.processPeerMessage(m); err != nil {
		httpx.Error(w, 403, err)
		return
	}
	httpx.JSON(w, 200, map[string]bool{"accepted": true})
}

func (s *State) processPeerMessage(m domain.SignedMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	pub, ok := s.memberKeys[m.SenderPeerID]
	if !ok {
		s.append("UNKNOWN_PEER_REJECTED", m.SenderPeerID, map[string]any{"reason": "public key not in bootstrap membership", "message_id": m.MessageID})
		return errors.New("unknown peer identity")
	}
	if p := s.peers[m.SenderPeerID]; p.Status == domain.PeerQuarantined || p.Status == domain.PeerRevoked {
		return errors.New("peer not trusted")
	}
	if err := s.guard.Validate(m, pub, time.Now()); err != nil {
		s.append("P2P_MESSAGE_REJECTED", m.SenderPeerID, map[string]any{"reason": err.Error(), "message_type": m.Type, "message_id": m.MessageID})
		return err
	}
	p := s.peers[m.SenderPeerID]
	if m.Type != "PEER_HEARTBEAT" && m.Type != "PEER_HELLO" {
		return errors.New("unsupported liveness message type")
	}
	if s.cfg.RequireChallenges {
		return nil
	}
	p.Status = domain.PeerVerified
	p.LastHeartbeat = time.Now().UTC()
	s.peers[m.SenderPeerID] = p
	return nil
}

// bootstrapWitnesses periodically (re-)establishes the capsule's trusted
// witness threshold. See collectWitnessesOnce in capsule_trust.go.
func (s *State) bootstrapWitnesses(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.collectWitnessesOnce(ctx)
		}
	}
}

// witnessSignatureValid accepts only a capsule-witness-domain signature by
// the registered membership key for id. Vote-domain and unprefixed
// signatures over the same hash are rejected.
func (s *State) witnessSignatureValid(id, capsuleHash, signature string) bool {
	return phoenixcrypto.VerifyDomain(s.memberKeys[id], phoenixcrypto.DomainCapsuleWitness, capsuleHash, signature)
}

func (s *State) Start(ctx context.Context) {
	go s.bootstrapWitnesses(ctx)
	if s.cfg.RequireChallenges {
		go s.monitor(ctx)
	}
	if s.cfg.OllamaURL != "" {
		go s.analyzeLoop(ctx)
	}
}

func (s *State) declare(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	if err := s.declareLocked("demo-operator"); err != nil {
		httpx.Error(w, 409, err)
		return
	}
	httpx.JSON(w, 201, s.epoch)
}

func (s *State) declareLocked(initiator string) error {
	if s.activePeersLocked() < s.cfg.Threshold {
		return errors.New("SAFE MODE: trusted quorum unavailable")
	}
	now := s.now().UTC()
	if s.epoch != nil && recovery.Usable(s.epoch, now) {
		return errors.New("active epoch already exists")
	}
	if s.cfg.EpochTTL <= 0 || s.cfg.EpochTTL > recovery.MaxEpochLifetime {
		return fmt.Errorf("configured epoch TTL must be positive and at most %s", recovery.MaxEpochLifetime)
	}
	// Recovery may only be anchored to a capsule that is known-good now,
	// counting only witnesses whose peers are still trusted.
	s.recomputeCapsuleTrustLocked()
	if s.capsule.Status != capsuleKnownGood {
		return errors.New("trust capsule is not known-good: insufficient trusted witnesses")
	}
	pub, priv, err := phoenixcrypto.NewKey()
	if err != nil {
		return err
	}
	e := &domain.RecoveryEpoch{EpochID: "PHX-" + strings.ToUpper(phoenixcrypto.Nonce()[:8]), IncidentID: "INC-" + strings.ToUpper(phoenixcrypto.Nonce()[:8]), CreatedAt: now, ExpiresAt: now.Add(s.cfg.EpochTTL), Status: domain.EpochProposed, Reason: "Primary IAM unavailable or untrusted", Initiator: "demo-operator", Threshold: s.cfg.Threshold, AuthorizedWorkloads: []string{"payment-api"}, AuthorizedResources: []string{"ledger-service"}, MaximumCredentialTTL: int64(s.cfg.CredentialTTL.Seconds()), CapsuleVersion: s.capsule.Version, TrustSnapshotHash: s.capsule.Hash, EphemeralIssuerPublicKey: phoenixcrypto.EncodePublic(pub), AuthorizationSignatures: map[string]string{}, RevocationState: "NONE"}
	if err := recovery.Transition(e, domain.EpochVoting, now); err != nil {
		return fmt.Errorf("cannot open epoch for voting: %w", err)
	}
	authorization := domain.EpochAuthorization{EpochID: e.EpochID, IncidentID: e.IncidentID, CreatedAt: e.CreatedAt, ExpiresAt: e.ExpiresAt, Threshold: e.Threshold, AuthorizedWorkloads: e.AuthorizedWorkloads, AuthorizedResources: e.AuthorizedResources, MaximumCredentialTTL: e.MaximumCredentialTTL, TrustSnapshotHash: e.TrustSnapshotHash, EphemeralIssuerPublicKey: e.EphemeralIssuerPublicKey}
	canonical, _ := json.Marshal(authorization)
	s.epoch = e
	s.epoch.Initiator = initiator
	s.authorization = authorization
	s.issuerPrivate = priv
	s.authorizationHash = phoenixcrypto.Hash(canonical)
	s.collector = quorum.New(s.cfg.Threshold, s.memberKeys)
	s.currentStep = 5
	s.append("INCIDENT_DECLARED", initiator, map[string]any{"authorization_hash": s.authorizationHash})
	return nil
}
func (s *State) vote(w http.ResponseWriter, r *http.Request) {
	status, err := s.collectVote(r.Context(), r.PathValue("peerID"))
	if err != nil {
		httpx.Error(w, status, err)
		return
	}
	httpx.JSON(w, 200, map[string]any{"accepted": true})
}

func (s *State) collectVote(ctx context.Context, id string) (int, error) {
	s.mu.RLock()
	if s.epoch == nil {
		s.mu.RUnlock()
		return 409, errors.New("epoch not accepting votes")
	}
	eCopy := *s.epoch
	e := &eCopy
	h := s.authorizationHash
	authorization := s.authorization
	p := s.peers[id]
	url, known := s.cfg.PeerURLs[id]
	now := s.now()
	capsuleUsable := s.capsule.Status == capsuleKnownGood && s.capsule.Hash == authorization.TrustSnapshotHash
	s.mu.RUnlock()
	// Refuse before contacting the peer: an expired or burned epoch must not
	// even solicit signatures, whatever its status field says.
	if err := recovery.AcceptingVotes(e, now); err != nil {
		return 409, err
	}
	if !capsuleUsable {
		return 409, errors.New("trust capsule for this authorization is not known-good")
	}
	if !known {
		return 403, errors.New("unknown peer cannot vote")
	}
	if p.Status != domain.PeerVerified || time.Since(p.LastHeartbeat) >= 8*time.Second {
		return 403, errors.New("voter lacks fresh eligible identity proof")
	}
	body, _ := json.Marshal(map[string]any{"authorization_hash": h, "authorization": authorization})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url+"/internal/sign-vote", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return 502, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, errors.New(string(b))
	}
	var msg domain.SignedMessage
	if err = json.NewDecoder(resp.Body).Decode(&msg); err != nil {
		return 502, err
	}
	if msg.SenderPeerID != id {
		return 403, errors.New("response signed by wrong peer")
	}
	v, err := s.validateVoteEnvelope(msg, e, h)
	if err != nil {
		s.mu.Lock()
		s.append("RECOVERY_VOTE_REJECTED", id, map[string]any{"reason": err.Error()})
		s.mu.Unlock()
		return 403, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// The peer round trip ran without the lock, so everything that made the
	// vote admissible is re-checked against current state and a fresh clock
	// reading before the vote is committed.
	now = s.now()
	if s.epoch == nil || s.epoch.EpochID != e.EpochID || s.authorizationHash != h {
		return 409, errors.New("epoch changed during vote")
	}
	if err = recovery.AcceptingVotes(s.epoch, now); err != nil {
		s.append("RECOVERY_VOTE_REJECTED", id, map[string]any{"reason": err.Error()})
		return 409, err
	}
	s.recomputeCapsuleTrustLocked()
	if s.capsule.Status != capsuleKnownGood || s.capsule.Hash != s.authorization.TrustSnapshotHash {
		s.append("RECOVERY_VOTE_REJECTED", id, map[string]any{"reason": "trust capsule no longer known-good"})
		return 409, errors.New("trust capsule for this authorization is no longer known-good")
	}
	if s.peers[id].Status != domain.PeerVerified || time.Since(s.peers[id].LastHeartbeat) >= 8*time.Second {
		return 409, errors.New("peer eligibility changed during vote")
	}
	if err = s.collector.Add(v, h); err != nil {
		s.append("RECOVERY_VOTE_REJECTED", id, map[string]any{"reason": err.Error()})
		return 403, err
	}
	s.epoch.ApprovedPeerIDs = s.collector.Voters()
	s.epoch.AuthorizationSignatures = s.collector.Signatures()
	count := s.collector.Count()
	s.currentStep = 5 + count
	s.append("RECOVERY_VOTE_ACCEPTED", id, map[string]any{"votes": count, "threshold": s.cfg.Threshold})
	if s.collector.Authorized() {
		if err = s.activateEpochLocked(count, now); err != nil {
			return 409, fmt.Errorf("vote recorded but epoch activation failed: %w", err)
		}
	}
	return 200, nil
}

// activateEpochLocked moves a VOTING epoch to ACTIVE through AUTHORIZED. Both
// transitions are applied to a copy and committed only if both succeed, so a
// refusal leaves the epoch untouched. EPOCH_AUTHORIZED and the completed
// recovery step are recorded only after a successful commit.
func (s *State) activateEpochLocked(votes int, now time.Time) error {
	if s.epoch == nil {
		return errors.New("no epoch")
	}
	next := *s.epoch
	for _, status := range []domain.EpochStatus{domain.EpochAuthorized, domain.EpochActive} {
		if err := recovery.Transition(&next, status, now); err != nil {
			s.append("EPOCH_ACTIVATION_FAILED", "quorum", map[string]any{"votes": votes, "stage": string(status), "status": string(s.epoch.Status), "reason": err.Error()})
			return err
		}
	}
	s.epoch.Status = next.Status
	s.currentStep = 9
	s.append("EPOCH_AUTHORIZED", "quorum", map[string]any{"votes": votes, "ephemeral_issuer": s.epoch.EphemeralIssuerPublicKey})
	return nil
}

func (s *State) validateVoteEnvelope(msg domain.SignedMessage, e *domain.RecoveryEpoch, expectedHash string) (quorum.Vote, error) {
	pub, ok := s.memberKeys[msg.SenderPeerID]
	if !ok {
		return quorum.Vote{}, errors.New("unauthorized voter")
	}
	if err := s.voteGuard.Validate(msg, pub, time.Now()); err != nil {
		return quorum.Vote{}, err
	}
	if msg.Type != "RECOVERY_VOTE" || msg.IncidentID != e.IncidentID || msg.EpochID != e.EpochID {
		return quorum.Vote{}, errors.New("vote context mismatch")
	}
	var payload struct {
		AuthorizationHash string `json:"authorization_hash"`
		VoteSignature     string `json:"vote_signature"`
	}
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		return quorum.Vote{}, errors.New("invalid vote payload")
	}
	if payload.AuthorizationHash != expectedHash || payload.VoteSignature == "" {
		return quorum.Vote{}, errors.New("vote authorization mismatch")
	}
	return quorum.Vote{PeerID: msg.SenderPeerID, AuthorizationHash: payload.AuthorizationHash, Signature: payload.VoteSignature}, nil
}

func (s *State) credentials(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WorkloadID  string   `json:"workload_id"`
		ImageDigest string   `json:"image_digest"`
		ConfigHash  string   `json:"config_hash"`
		Audience    string   `json:"audience"`
		Permissions []string `json:"permissions"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	if s.securityLevel == "SAFE_MODE" {
		s.append("CREDENTIAL_REJECTED", req.WorkloadID, map[string]any{"reason": "trusted quorum unavailable; privileged issuance blocked"})
		httpx.Error(w, 403, errors.New("SAFE MODE blocks new privileged credentials"))
		return
	}
	if s.epoch == nil || !recovery.Usable(s.epoch, s.now()) || s.issuerPrivate == nil {
		httpx.Error(w, 403, errors.New("no usable recovery epoch"))
		return
	}
	s.recomputeCapsuleTrustLocked()
	if s.capsule.Status != capsuleKnownGood || req.WorkloadID != s.capsule.WorkloadID || req.ImageDigest != s.capsule.ImageDigest || req.ConfigHash != s.capsule.ConfigHash {
		s.currentStep = 10
		s.append("ATTESTATION_FAILED", req.WorkloadID, map[string]any{"expected_image": s.capsule.ImageDigest, "actual_image": req.ImageDigest, "reason": "known-good evidence mismatch"})
		httpx.Error(w, 403, errors.New("workload attestation mismatch"))
		return
	}
	for _, p := range req.Permissions {
		if !permissionAllowed(s.capsule.AllowedActions, p) {
			s.append("PRIVILEGE_ESCALATION_BLOCKED", req.WorkloadID, map[string]any{"permission": p, "policy": "workload.rego"})
			httpx.Error(w, 403, errors.New("permission outside recovery policy"))
			return
		}
	}
	if req.Audience != "ledger-service" {
		httpx.Error(w, 403, errors.New("resource outside recovery policy"))
		return
	}
	if s.cfg.OPAURL != "" && s.cfg.OPAURL != "embedded" {
		input, _ := json.Marshal(map[string]any{"input": map[string]any{"workload_id": req.WorkloadID, "image_digest": req.ImageDigest, "config_hash": req.ConfigHash, "permissions": req.Permissions, "capsule": map[string]any{"image_digest": s.capsule.ImageDigest, "config_hash": s.capsule.ConfigHash}}})
		opaReq, _ := http.NewRequest(http.MethodPost, s.cfg.OPAURL+"/v1/data/phoenix/workload/allow", bytes.NewReader(input))
		opaReq.Header.Set("Content-Type", "application/json")
		resp, err := s.client.Do(opaReq)
		if err != nil {
			s.append("CREDENTIAL_REJECTED", req.WorkloadID, map[string]any{"reason": "OPA unavailable; fail closed"})
			httpx.Error(w, 503, errors.New("policy engine unavailable"))
			return
		}
		var decision struct {
			Result bool `json:"result"`
		}
		err = json.NewDecoder(resp.Body).Decode(&decision)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || !decision.Result {
			s.append("PRIVILEGE_ESCALATION_BLOCKED", req.WorkloadID, map[string]any{"reason": "OPA deny"})
			httpx.Error(w, 403, errors.New("OPA recovery policy denied request"))
			return
		}
	}
	now := s.now()
	// Re-check with the signing-time clock: the policy call above may have
	// taken long enough for the epoch to reach its expiry instant.
	if !recovery.Usable(s.epoch, now) || s.issuerPrivate == nil {
		httpx.Error(w, 403, errors.New("no usable recovery epoch"))
		return
	}
	ttl := s.cfg.CredentialTTL
	if maximum := time.Duration(s.capsule.MaximumEmergencyTTL) * time.Second; ttl > maximum {
		ttl = maximum
	}
	if maximum := time.Duration(s.authorization.MaximumCredentialTTL) * time.Second; ttl > maximum {
		ttl = maximum
	}
	if until := s.epoch.ExpiresAt.Sub(now); ttl > until {
		ttl = until
	}
	if ttl < time.Second {
		httpx.Error(w, 403, errors.New("credential lifetime exhausted"))
		return
	}
	c := identity.Claims{Iss: "spiffe://phoenix.local/recovery/" + s.epoch.EpochID, Sub: "spiffe://phoenix.local/recovery/" + s.epoch.EpochID + "/payment-api", Aud: req.Audience, Iat: now.Unix(), Nbf: now.Add(-time.Second).Unix(), Exp: now.Add(ttl).Unix(), JTI: phoenixcrypto.Nonce(), EpochID: s.epoch.EpochID, IncidentID: s.epoch.IncidentID, WorkloadID: req.WorkloadID, CapsuleHash: s.capsule.Hash, Permissions: req.Permissions, IssuerKeyID: "epoch-" + s.epoch.EpochID}
	tok, err := identity.Issue(s.issuerPrivate, c)
	if err != nil {
		httpx.Error(w, 500, err)
		return
	}
	s.currentStep = 12
	s.applicationStatus = "ONLINE"
	s.append("EMERGENCY_CREDENTIAL_ISSUED", req.WorkloadID, map[string]any{"expires_at": c.Exp, "audience": c.Aud, "permissions": c.Permissions})
	httpx.JSON(w, 200, map[string]any{"token": tok, "expires_at": c.Exp, "identity": c.Sub})
}
func permissionAllowed(allowed []string, requested string) bool {
	for _, a := range allowed {
		if a == requested {
			return true
		}
	}
	return false
}
func (s *State) epochAuthorization(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshLocked()
	if s.epoch == nil {
		httpx.JSON(w, 404, map[string]any{"ok": false, "error": "no epoch", "ended_epoch_id": s.endedEpochID})
		return
	}
	httpx.JSON(w, 200, map[string]any{"epoch_id": s.epoch.EpochID, "status": s.epoch.Status, "public_key": s.epoch.EphemeralIssuerPublicKey, "expires_at": s.epoch.ExpiresAt, "threshold": s.epoch.Threshold, "signatures": s.epoch.AuthorizationSignatures, "revocation_state": s.epoch.RevocationState, "authorization_hash": s.authorizationHash, "authorization": s.authorization})
}

func post(client *http.Client, url string) error {
	req, _ := http.NewRequest(http.MethodPost, url, nil)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s returned %s", url, resp.Status)
	}
	return nil
}
func (s *State) action(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	switch action {
	case "compromise-iam":
		if err := post(s.client, s.cfg.IAMURL+"/admin/compromise"); err != nil {
			httpx.Error(w, 502, err)
			return
		}
		s.mu.Lock()
		s.iamStatus = "COMPROMISED"
		s.applicationStatus = "DEGRADED"
		s.currentStep = 2
		s.append("IAM_COMPROMISED", "attack-lab", map[string]any{"data_plane": "healthy", "trust_plane": "broken"})
		s.mu.Unlock()
	case "tamper-workload":
		if err := post(s.client, s.cfg.PaymentURL+"/admin/tamper"); err != nil {
			httpx.Error(w, 502, err)
			return
		}
		s.mu.Lock()
		s.append("WORKLOAD_TAMPERED", "attack-lab", map[string]any{"image_digest": "sha256:TAMPERED"})
		s.mu.Unlock()
	case "excess-privilege":
		s.mu.Lock()
		allowed := permissionAllowed(s.capsule.AllowedActions, "iam:admin")
		if !allowed {
			s.append("PRIVILEGE_ESCALATION_BLOCKED", "payment-api", map[string]any{"requested": "iam:admin", "reason": "evaluated by credential permission policy", "decision": "DENY"})
		}
		s.mu.Unlock()
		if allowed {
			httpx.Error(w, 500, errors.New("unsafe policy configuration accepted iam:admin"))
			return
		}
	case "rogue-peer":
		_, rogueKey, err := phoenixcrypto.NewKey()
		if err != nil {
			httpx.Error(w, 500, err)
			return
		}
		message, _ := protocol.New("PEER_HELLO", "rogue-peer-6", "", "", 1, map[string]any{"claim": "recovery-signer"}, rogueKey, time.Now())
		if err = s.processPeerMessage(message); err == nil {
			httpx.Error(w, 500, errors.New("unknown peer was accepted"))
			return
		}
		s.mu.Lock()
		s.currentStep = 13
		s.append("ROGUE_ADMISSION_BLOCKED", "rogue-peer-6", map[string]any{"validator_result": err.Error(), "public_key_registered": false})
		s.mu.Unlock()
	case "replay-old-vote":
		s.mu.RLock()
		epoch := s.epoch
		hash := s.authorizationHash
		s.mu.RUnlock()
		if epoch == nil {
			httpx.Error(w, 409, errors.New("declare an incident and record a vote first"))
			return
		}
		var replay domain.SignedMessage
		source := ""
		for id, url := range s.cfg.PeerURLs {
			resp, err := s.client.Get(url + "/internal/last-vote")
			if err != nil {
				continue
			}
			_ = json.NewDecoder(resp.Body).Decode(&replay)
			resp.Body.Close()
			if replay.MessageID != "" {
				source = id
				break
			}
		}
		if source == "" {
			httpx.Error(w, 409, errors.New("record a legitimate vote before replaying it"))
			return
		}
		if _, err := s.validateVoteEnvelope(replay, epoch, hash); err == nil {
			httpx.Error(w, 500, errors.New("replayed vote was accepted"))
			return
		} else {
			s.mu.Lock()
			s.append("REPLAY_ATTEMPT_REJECTED", source, map[string]any{"reason": err.Error(), "message_id": replay.MessageID, "nonce": replay.Nonce})
			s.mu.Unlock()
		}
	case "kill-peer":
		if err := s.setPeerOnline("peer-5", false); err != nil {
			httpx.Error(w, 502, err)
			return
		}
	case "restore-peer":
		if err := s.setPeerOnline("peer-5", true); err != nil {
			httpx.Error(w, 502, err)
			return
		}
	case "burn-epoch":
		s.mu.Lock()
		if s.epoch == nil {
			s.mu.Unlock()
			httpx.Error(w, 409, errors.New("no epoch"))
			return
		}
		previous := s.epoch.Status
		if previous == domain.EpochActive || previous == domain.EpochDegraded || previous == domain.EpochAuthorized {
			now := s.now()
			if s.transitionLocked(domain.EpochRevoking, now) {
				s.transitionLocked(domain.EpochRevoked, now)
			}
		}
		// Revocation and key destruction are unconditional, even when the
		// status cannot move (a VOTING epoch has no legal path to REVOKING).
		// RevocationState then blocks further votes, activation and issuance.
		s.epoch.RevocationState = "BURNED"
		s.issuerPrivate = nil
		s.currentStep = 14
		s.applicationStatus = "DEGRADED"
		s.append("EPOCH_BURNED", "demo-operator", map[string]any{"issuer_private_key": "destroyed", "previous_status": string(previous), "status": string(s.epoch.Status)})
		s.mu.Unlock()
	case "reset":
		for _, url := range []string{s.cfg.IAMURL + "/admin/restore", s.cfg.PaymentURL + "/admin/reset"} {
			if err := post(s.client, url); err != nil {
				httpx.Error(w, 502, err)
				return
			}
		}
		for _, url := range s.cfg.PeerURLs {
			if err := post(s.client, url+"/admin/online"); err != nil {
				httpx.Error(w, 502, err)
				return
			}
		}
		s.mu.Lock()
		if s.epoch != nil {
			s.endedEpochID = s.epoch.EpochID
		}
		s.epoch = nil
		s.collector = nil
		s.authorization = domain.EpochAuthorization{}
		s.authorizationHash = ""
		s.issuerPrivate = nil
		s.iamStatus = "HEALTHY"
		s.applicationStatus = "ONLINE"
		s.securityLevel = "SECURE"
		s.currentStep = 1
		// Strike witnesses from quarantined or revoked peers before their status
		// is cleared, so clearing quarantine never revives an old witness
		// signature. Those peers must witness afresh to count again.
		s.recomputeCapsuleTrustLocked()
		// This explicit demo reset is the only path that clears quarantine or
		// revocation. Each cleared peer is recorded before its status changes.
		cleared := []string{}
		for id, p := range s.peers {
			if p.Status == domain.PeerQuarantined || p.Status == domain.PeerRevoked {
				cleared = append(cleared, id)
			}
		}
		sort.Strings(cleared)
		for _, id := range cleared {
			s.append("PEER_QUARANTINE_CLEARED", "demo-operator", map[string]any{"peer_id": id, "previous_status": string(s.peers[id].Status), "reason": "explicit demo reset"})
		}
		for id, p := range s.peers {
			p.Status = domain.PeerOffline
			p.LastHeartbeat = time.Time{}
			s.peers[id] = p
		}
		s.trust = map[string]TrustEvidence{}
		// Signer selection is re-derived from fresh evidence; do not carry a
		// selection made before the reset. The operator's autopilot setting stays.
		s.automation.Selected = []string{}
		s.automation.Switches = 0
		s.automation.LastSwitch = time.Time{}
		s.automation.Reason = ""
		s.refreshLocked()
		s.append("DEMO_RESET", "demo-operator", map[string]any{"state": "healthy", "quarantine_cleared": cleared, "capsule_status": s.capsule.Status, "capsule_trusted_witnesses": len(s.capsule.Witnesses)})
		s.mu.Unlock()
	default:
		httpx.Error(w, 404, errors.New("unknown adversarial action"))
		return
	}
	httpx.JSON(w, 200, map[string]any{"ok": true, "action": action})
}
func (s *State) setPeerOnline(id string, online bool) error {
	url := s.cfg.PeerURLs[id]
	endpoint := "/admin/offline"
	if online {
		endpoint = "/admin/online"
	}
	if err := post(s.client, url+endpoint); err != nil {
		return err
	}
	s.mu.Lock()
	p := s.peers[id]
	payload := map[string]any{"fault_injection": "local network and signing partition"}
	if p.Status == domain.PeerQuarantined || p.Status == domain.PeerRevoked {
		// Reachability toggles never lift quarantine or revocation; only the
		// explicit demo reset may do that.
		payload["trust_status_preserved"] = string(p.Status)
	} else {
		// Only a fresh, signed identity proof can restore verified status.
		p.Status = domain.PeerOffline
	}
	s.peers[id] = p
	s.append(map[bool]string{true: "PEER_RESTORED", false: "PEER_OFFLINE"}[online], id, payload)
	s.mu.Unlock()
	return nil
}

func (s *State) Run(ctx context.Context, addr string, security ...*httpx.Security) error {
	var transport *httpx.Security
	if len(security) > 0 {
		transport = security[0]
	}
	s.client = transport.Client(3 * time.Second)
	s.Start(ctx)
	slog.Info("coordinator listening", "addr", addr)
	return httpx.Serve(ctx, addr, s.Handler(), transport)
}
