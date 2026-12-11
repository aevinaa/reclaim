package coordinator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net/http"
	"net/http/httptest"

	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
)

type httptestReq struct{ r *http.Request }

// newReq builds a GET /v2/state request that appears to come over mTLS from "gateway".
func newReq(assertionJSON []byte) *httptestReq {
	r := httptest.NewRequest("GET", "/v2/state", nil)
	r.Header.Set(proto.AssertionHeader, base64.RawURLEncoding.EncodeToString(assertionJSON))
	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "gateway"}}
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
	return &httptestReq{r: r.WithContext(context.WithValue(r.Context(), callerKeyForTest(), "gateway"))}
}

func callerKeyForTest() any { return httpx.CallerContextKey }
