package peer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/phoenix/capsule"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
	"github.com/phoenixmesh/phoenixmesh/phoenix/recovery"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

type Server struct {
	ID, Coordinator string
	priv            ed25519.PrivateKey
	seq             atomic.Uint64
	client          *http.Client
	mu              sync.Mutex
	offline         bool
	equivocate      bool
	lastVote        domain.SignedMessage
	mesh            *Mesh
	memberKeys      map[string]ed25519.PublicKey
	// Capsules this peer hashed, policy-checked and witnessed itself, and the
	// authorization it signed per epoch. Guarded by mu; see authorization.go.
	witnessed      map[string]domain.TrustCapsule
	witnessedOrder []string
	votes          map[string]voteRecord
	now            func() time.Time
}

func New(id, coordinator, privateSeed string, members ...map[string]ed25519.PublicKey) *Server {
	priv, err := phoenixcrypto.PrivateFromSeed(privateSeed)
	if err != nil {
		panic("peer private seed configuration invalid")
	}
	s := &Server{ID: id, Coordinator: coordinator, priv: priv, client: &http.Client{Timeout: 3 * time.Second}, witnessed: map[string]domain.TrustCapsule{}, votes: map[string]voteRecord{}, now: time.Now}
	_, s.memberKeys = membership.Demo()
	if len(members) > 0 && members[0] != nil {
		s.memberKeys = members[0]
	}
	if pub, ok := s.memberKeys[id]; !ok || !pub.Equal(priv.Public()) {
		panic("peer key does not match membership")
	}
	s.seq.Store(uint64(time.Now().UnixNano()))
	return s
}
func (s *Server) envelope(kind, incident, epoch string, payload any) (domain.SignedMessage, error) {
	return protocol.New(kind, s.ID, incident, epoch, s.seq.Add(1), payload, s.priv, time.Now())
}
func (s *Server) heartbeat(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.mu.Lock()
			off := s.offline
			s.mu.Unlock()
			if off {
				continue
			}
			msg, _ := s.envelope("PEER_HEARTBEAT", "", "", map[string]any{"integrity": "OK"})
			_ = s.mesh.Publish(ctx, msg)
			b, _ := json.Marshal(msg)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.Coordinator+"/internal/peer-message", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			resp, err := s.client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
		}
	}
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		httpx.JSON(w, 200, map[string]any{"status": "ok", "peer_id": s.ID})
	})
	mux.HandleFunc("POST /internal/sign-vote", s.signVote)
	mux.HandleFunc("POST /internal/witness", s.witness)
	mux.HandleFunc("POST /internal/challenge", s.challenge)
	mux.HandleFunc("POST /lab/equivocate", s.labEquivocate)
	mux.HandleFunc("POST /admin/offline", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.offline = true
		s.mesh.SetMuted(true)
		s.mu.Unlock()
		httpx.JSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /admin/online", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.offline = false
		s.equivocate = false
		s.mesh.SetMuted(false)
		s.mu.Unlock()
		httpx.JSON(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /internal/last-vote", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		httpx.JSON(w, 200, s.lastVote)
	})
	mux.HandleFunc("GET /mesh/status", func(w http.ResponseWriter, r *http.Request) {
		httpx.JSON(w, 200, s.mesh.Status())
	})
	return httpx.CORS(mux)
}
func (s *Server) signVote(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AuthorizationHash string                    `json:"authorization_hash"`
		Authorization     domain.EpochAuthorization `json:"authorization"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	authBytes, _ := json.Marshal(req.Authorization)
	computed := phoenixcrypto.Hash(authBytes)
	if req.AuthorizationHash == "" || computed != req.AuthorizationHash {
		httpx.Error(w, 400, errors.New("authorization hash does not match authorization"))
		return
	}
	// Independent checks on this peer's own clock: structure, canonical
	// fields, the 10-minute lifetime limit, credential TTL and expiry.
	now := s.now()
	if err := recovery.ValidateAuthorization(req.Authorization, now); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	s.mu.Lock()
	if s.offline {
		s.mu.Unlock()
		httpx.Error(w, 503, errors.New("peer offline"))
		return
	}
	// Binding to a capsule this peer witnessed, scope within that capsule, and
	// one authorization per epoch. The vote is recorded before it is signed.
	status, err := s.authorizeVoteLocked(req.Authorization, req.AuthorizationHash, now)
	s.mu.Unlock()
	if err != nil {
		httpx.Error(w, status, err)
		return
	}
	voteSignature, err := phoenixcrypto.SignDomain(s.priv, phoenixcrypto.DomainEpochVote, req.AuthorizationHash)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	vote := map[string]string{"authorization_hash": req.AuthorizationHash, "vote_signature": voteSignature}
	msg, err := s.envelope("RECOVERY_VOTE", req.Authorization.IncidentID, req.Authorization.EpochID, vote)
	if err != nil {
		httpx.Error(w, 500, err)
		return
	}
	s.mu.Lock()
	s.lastVote = msg
	s.mu.Unlock()
	httpx.JSON(w, 200, msg)
}
func (s *Server) witness(w http.ResponseWriter, r *http.Request) {
	// The peer receives the full capsule and computes its hash itself, so it
	// never signs a hash whose content it has not seen and policy-checked.
	var req struct {
		Capsule domain.TrustCapsule `json:"capsule"`
	}
	if err := httpx.Decode(r, &req); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	if err := recovery.ValidateCapsulePolicy(req.Capsule); err != nil {
		httpx.Error(w, 400, err)
		return
	}
	capsuleHash, err := capsule.Hash(req.Capsule)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	s.mu.Lock()
	off := s.offline
	s.mu.Unlock()
	if off {
		httpx.Error(w, 503, errors.New("peer offline"))
		return
	}
	signature, err := phoenixcrypto.SignDomain(s.priv, phoenixcrypto.DomainCapsuleWitness, capsuleHash)
	if err != nil {
		httpx.Error(w, 400, err)
		return
	}
	s.mu.Lock()
	s.rememberWitnessedLocked(capsuleHash, req.Capsule)
	s.mu.Unlock()
	httpx.JSON(w, 200, map[string]string{"peer_id": s.ID, "capsule_hash": capsuleHash, "signature": signature})
}
func (s *Server) Run(ctx context.Context, addr string, security ...*httpx.Security) error {
	var transport *httpx.Security
	if len(security) > 0 {
		transport = security[0]
	}
	s.client = transport.Client(3 * time.Second)
	mesh, err := NewMesh(ctx, s.ID, s.priv, s.memberKeys)
	if err != nil {
		return err
	}
	s.mesh = mesh
	defer mesh.Close()
	hello, _ := s.envelope("PEER_HELLO", "", "", map[string]any{"libp2p_peer_id": mesh.Status().Libp2pPeerID})
	_ = mesh.Publish(ctx, hello)
	go s.heartbeat(ctx)
	slog.Info("peer listening", "peer", s.ID, "addr", addr)
	return httpx.Serve(ctx, addr, s.Handler(), transport)
}
