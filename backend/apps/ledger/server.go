package ledger

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/identity"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
	"github.com/phoenixmesh/phoenixmesh/phoenix/recovery"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

type Server struct {
	Coordinator     string
	client          *http.Client
	sequence        atomic.Uint64
	db              *sql.DB
	memberKeys      map[string]ed25519.PublicKey
	memberThreshold int
	normalPublic    ed25519.PublicKey
	// mu guards recoveries: active recoveries this ledger has itself verified
	// as quorum-signed (see recovery.go). now is the ledger's clock.
	mu         sync.Mutex
	recoveries map[string]recoveryRecord
	now        func() time.Time
}

type Config struct {
	MemberKeys   map[string]ed25519.PublicKey
	NormalPublic ed25519.PublicKey
}

func New(coord, databaseURL string, configs ...Config) *Server {
	_, keys := membership.Demo()
	pub, _ := phoenixcrypto.DeterministicKey("normal-iam")
	if len(configs) > 0 {
		if configs[0].MemberKeys != nil {
			keys = configs[0].MemberKeys
		}
		if configs[0].NormalPublic != nil {
			pub = configs[0].NormalPublic
		}
	}
	s := &Server{Coordinator: coord, client: &http.Client{Timeout: 3 * time.Second}, memberKeys: keys, memberThreshold: recovery.RequiredThreshold, normalPublic: pub, recoveries: map[string]recoveryRecord{}, now: time.Now}
	if databaseURL != "" {
		s.db, _ = sql.Open("pgx", databaseURL)
	}
	return s
}
func has(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}
func (s *Server) verify(token string) (identity.Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return identity.Claims{}, errors.New("malformed bearer credential")
	}
	payload, err := decodePart(parts[1])
	if err != nil {
		return identity.Claims{}, err
	}
	var hint identity.Claims
	if err = json.Unmarshal(payload, &hint); err != nil {
		return hint, err
	}
	if hint.EpochID == "" {
		claims, err := identity.Verify(token, s.normalPublic, ledgerResource, s.now())
		if err != nil {
			return claims, err
		}
		if claims.Iss != "https://normal-iam.local" || claims.Sub != "spiffe://phoenix.local/normal/payment-api" || claims.WorkloadID != "payment-api" || claims.IssuerKeyID != "normal-iam-1" {
			return claims, errors.New("normal identity context invalid")
		}
		// F5: a valid normal-IAM token does not bypass an active recovery
		// that covers this resource and workload, regardless of when it was
		// issued.
		if err := s.normalIdentityAllowed(claims.WorkloadID); err != nil {
			return claims, err
		}
		return claims, nil
	}
	a, status, err := s.fetchEpochState()
	if err != nil {
		return hint, err
	}
	if status != 200 {
		return hint, errors.New("recovery epoch unavailable")
	}
	now := s.now()
	s.observe(a, status, now)
	// Token-independent checks (quorum, structure, 10-minute lifetime,
	// expiry, canonical trust snapshot), then this ledger's own scope and the
	// binding of the token to the signed epoch and capsule.
	auth, err := s.quorumAuthorization(a, now)
	if err != nil {
		return hint, err
	}
	if a.EpochID != hint.EpochID || a.Status != "ACTIVE" || a.RevocationState != "NONE" ||
		auth.IncidentID != hint.IncidentID || auth.TrustSnapshotHash != hint.CapsuleHash ||
		!has(auth.AuthorizedWorkloads, hint.WorkloadID) || !has(auth.AuthorizedResources, ledgerResource) {
		return hint, errors.New("epoch authorization invalid or revoked")
	}
	pub, err := phoenixcrypto.DecodePublic(a.PublicKey)
	if err != nil {
		return hint, err
	}
	claims, err := identity.Verify(token, pub, ledgerResource, now)
	if err != nil {
		return claims, err
	}
	if claims.Iss != "spiffe://phoenix.local/recovery/"+auth.EpochID || claims.Sub != claims.Iss+"/"+claims.WorkloadID || claims.IssuerKeyID != "epoch-"+auth.EpochID ||
		claims.Exp > auth.ExpiresAt.Unix() || claims.Exp-claims.Iat > auth.MaximumCredentialTTL || claims.Iat < auth.CreatedAt.Unix() {
		return claims, errors.New("credential exceeds signed epoch context or lifetime")
	}
	for _, permission := range claims.Permissions {
		if permission != "ledger:read" && permission != "ledger:write" {
			return claims, errors.New("credential permission outside ledger policy")
		}
	}
	return claims, nil
}
func decodePart(s string) ([]byte, error) { return base64RawDecode(s) }
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { httpx.JSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /transactions", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			httpx.Error(w, 401, errors.New("MACHINE IDENTITY INVALID"))
			return
		}
		c, err := s.verify(strings.TrimPrefix(auth, "Bearer "))
		if err != nil || !has(c.Permissions, "ledger:write") {
			if err == nil {
				err = errors.New("permission denied")
			}
			httpx.Error(w, 403, err)
			return
		}
		id := s.sequence.Add(1)
		if s.db != nil {
			var databaseID uint64
			err = s.db.QueryRowContext(r.Context(), "INSERT INTO ledger_transactions(subject, issuer, amount) VALUES ($1,$2,$3) RETURNING id", c.Sub, c.Iss, 42).Scan(&databaseID)
			if err != nil {
				httpx.Error(w, 503, errors.New("ledger database unavailable"))
				return
			}
			id = databaseID
		}
		httpx.JSON(w, 201, map[string]any{"accepted": true, "transaction_id": id, "authenticated_subject": c.Sub, "issuer": c.Iss})
	})
	return httpx.CORS(mux)
}
func (s *Server) Run(ctx context.Context, addr string, security ...*httpx.Security) error {
	var transport *httpx.Security
	if len(security) > 0 {
		transport = security[0]
	}
	s.client = transport.Client(3 * time.Second)
	if s.db != nil {
		var err error
		for attempt := 0; attempt < 20; attempt++ {
			err = s.db.PingContext(ctx)
			if err == nil {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		if err != nil {
			return err
		}
		if _, err = s.db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS ledger_transactions(id BIGSERIAL PRIMARY KEY, subject TEXT NOT NULL, issuer TEXT NOT NULL, amount NUMERIC NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())"); err != nil {
			return err
		}
		defer s.db.Close()
	}
	return httpx.Serve(ctx, addr, s.Handler(), transport)
}
