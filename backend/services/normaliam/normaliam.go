// Package normaliam is the normal IAM issuer (the assumed-compromisable component,
// ARCHITECTURE_V2 TB4). It issues EdDSA workload tokens over mTLS. It has no
// influence on recovery trust.
package normaliam

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/svc"
	"github.com/phoenixmesh/phoenixmesh/internal/token"
)

const TokenTTL = 5 * time.Minute

func Run(ctx context.Context) error {
	base, err := svc.Start(ctx, false)
	if err != nil {
		return err
	}
	key, err := sig.ReadPrivate(filepath.Join(base.Env.Secrets, "signer.key"))
	if err != nil {
		return err
	}
	kid := os.Getenv("NORMAL_IAM_KID")
	pub, err := base.EA.Get().IAMKey(kid)
	if err != nil {
		return err
	}
	if !pub.Equal(key.Public()) {
		return errors.New("signer key does not match the trusted key for NORMAL_IAM_KID")
	}
	var mu sync.Mutex
	simulated := false
	r := httpx.NewRouter()
	r.Handle("POST /v2/token", []string{"payment-api", "reporting-api"}, func(w http.ResponseWriter, req *http.Request) {
		var in struct {
			Permissions []string `json:"permissions"`
		}
		if err := httpx.Decode(req, &in); err != nil {
			httpx.Error(w, http.StatusBadRequest, err)
			return
		}
		caller := httpx.Caller(req)
		var allowed []string
		for _, wl := range base.EA.Get().Trust.Workloads {
			if wl.Identity == caller {
				allowed = wl.Permissions
			}
		}
		perms := []string{}
		for _, p := range in.Permissions {
			for _, a := range allowed {
				if p == a {
					perms = append(perms, p)
				}
			}
		}
		if len(perms) == 0 {
			httpx.Error(w, http.StatusForbidden, errors.New("no requested permission is in the workload role"))
			return
		}
		now := time.Now()
		b := make([]byte, 12)
		_, _ = rand.Read(b)
		t, err := token.Sign(key, kid, token.Claims{Issuer: "normal-iam", Subject: caller, Audience: "ledger-service", ID: hex.EncodeToString(b),
			IssuedAt: now.Unix(), NotBefore: now.Unix(), Expires: now.Add(TokenTTL).Unix(), Kid: kid, Permissions: perms})
		if err != nil {
			httpx.Error(w, http.StatusInternalServerError, err)
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{"token": t})
	})
	r.Handle("POST /v2/lab/{action}", []string{"coordinator"}, func(w http.ResponseWriter, req *http.Request) {
		if !base.Env.Lab {
			http.NotFound(w, req)
			return
		}
		mu.Lock()
		simulated = req.PathValue("action") == "compromise-iam"
		mu.Unlock()
		httpx.JSON(w, http.StatusOK, map[string]any{"simulated_compromise": simulated, "simulated": true,
			"note": "Lab input only: trust is unchanged until an analyst signs ISSUER_COMPROMISE."})
	})
	r.Handle("GET /healthz", []string{"*"}, func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		httpx.JSON(w, http.StatusOK, map[string]any{"status": "ok", "kid": kid, "lab_simulated_compromise": simulated})
	})
	return httpx.Serve(ctx, base.Env.Listen, base.TLS, r)
}
