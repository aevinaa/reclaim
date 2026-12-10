package peer

import (
	"errors"
	"net/http"
	"os"

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
)

// A challenge is unique to a verifier's request; a signature proves possession
// of the registered key, not that the operating system is uncompromised.
type ChallengeClaim struct {
	Challenge string `json:"challenge"`
	Statement string `json:"statement"`
}

type ChallengeResponse struct {
	Statements []domain.SignedMessage `json:"statements"`
}

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Challenge string `json:"challenge"`
	}
	if err := httpx.Decode(r, &request); err != nil || len(request.Challenge) < 16 || len(request.Challenge) > 128 {
		httpx.Error(w, 400, errors.New("bounded random challenge required"))
		return
	}
	s.mu.Lock()
	offline, equivocate := s.offline, s.equivocate
	s.mu.Unlock()
	if offline {
		httpx.Error(w, 503, errors.New("peer unavailable"))
		return
	}
	first, _ := s.envelope("IDENTITY_PROOF", "", "", ChallengeClaim{request.Challenge, "READY"})
	result := ChallengeResponse{Statements: []domain.SignedMessage{first}}
	if equivocate {
		// Controlled Byzantine fault: real contradictory signatures from this
		// peer process, observable over HTTP by the independent monitor.
		second, _ := s.envelope("IDENTITY_PROOF", "", "", ChallengeClaim{request.Challenge, "REFUSE"})
		result.Statements = append(result.Statements, second)
	}
	httpx.JSON(w, 200, result)
}

func (s *Server) labEquivocate(w http.ResponseWriter, r *http.Request) {
	if os.Getenv("PHOENIX_LAB") != "true" {
		httpx.Error(w, 403, errors.New("controlled faults require PHOENIX_LAB=true"))
		return
	}
	s.mu.Lock()
	s.equivocate = true
	s.mu.Unlock()
	httpx.JSON(w, 200, map[string]any{"peer_id": s.ID, "fault": "signed equivocation", "request_id": phoenixcrypto.Nonce()})
}
