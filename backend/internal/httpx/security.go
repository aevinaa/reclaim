package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Security is immutable after construction. A nil Security preserves local demo HTTP.
type Security struct {
	certificate tls.Certificate
	roots       *x509.CertPool
	identity    string
	targets     map[string]string
}

type TLSFiles struct{ Certificate, Key, CA string }

const servicePrefix = "spiffe://phoenix.local/service/"

func certificateIdentity(cert *x509.Certificate) (string, error) {
	if len(cert.URIs) != 1 || !strings.HasPrefix(cert.URIs[0].String(), servicePrefix) {
		return "", errors.New("exactly one PhoenixMesh service URI SAN required")
	}
	id := strings.TrimPrefix(cert.URIs[0].String(), servicePrefix)
	if id == "" || strings.ContainsAny(id, "/?#%") {
		return "", errors.New("invalid service identity")
	}
	return id, nil
}

// LoadSecurity pins each outbound origin to a service identity, in addition to
// ordinary CA, validity, EKU and hostname verification. No HTTP fallback exists.
func LoadSecurity(files TLSFiles, identity string, targets map[string]string) (*Security, error) {
	cert, err := tls.LoadX509KeyPair(files.Certificate, files.Key)
	if err != nil {
		return nil, fmt.Errorf("load service certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	id, err := certificateIdentity(leaf)
	if err != nil || id != identity {
		return nil, errors.New("certificate does not match configured service identity")
	}
	pem, err := os.ReadFile(files.CA)
	if err != nil {
		return nil, fmt.Errorf("load service CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("service CA contains no certificates")
	}
	intermediates := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		intermediates.AddCert(c)
	}
	for _, usage := range []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return nil, fmt.Errorf("invalid service certificate: %w", err)
		}
	}
	s := &Security{certificate: cert, roots: roots, identity: identity, targets: map[string]string{}}
	for address, target := range targets {
		u, err := url.Parse(address)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || target == "" {
			return nil, errors.New("mTLS service targets must be HTTPS origins with identities")
		}
		s.targets[u.Scheme+"://"+u.Host] = target
	}
	return s, nil
}

func (s *Security) ServerTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.certificate}, ClientCAs: s.roots, ClientAuth: tls.RequireAndVerifyClientCert}
}

type serviceTransport struct{ routes map[string]*http.Transport }

func (t *serviceTransport) CloseIdleConnections() {
	for _, transport := range t.routes {
		transport.CloseIdleConnections()
	}
}

func (t *serviceTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	transport, ok := t.routes[r.URL.Scheme+"://"+r.URL.Host]
	if !ok || r.URL.User != nil {
		return nil, errors.New("request target is not a configured mTLS service")
	}
	return transport.RoundTrip(r)
}

func (s *Security) Client(timeout time.Duration) *http.Client {
	if s == nil {
		return &http.Client{Timeout: timeout}
	}
	routes := map[string]*http.Transport{}
	for origin, expected := range s.targets {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil // service credentials must not be routed through an ambient proxy
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.certificate}, RootCAs: s.roots, VerifyConnection: func(state tls.ConnectionState) error {
			id, err := certificateIdentity(state.PeerCertificates[0])
			if err != nil || id != expected {
				return errors.New("unexpected remote service identity")
			}
			return nil
		}}
		routes[origin] = transport
	}
	return &http.Client{Timeout: timeout, Transport: &serviceTransport{routes}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("service redirects are disabled") }}
}

func isPeer(id string) bool {
	return id == "peer-1" || id == "peer-2" || id == "peer-3" || id == "peer-4" || id == "peer-5"
}

func allowed(service, caller, method, path string) bool {
	known := isPeer(caller) || caller == "coordinator" || caller == "normal-iam" || caller == "payment-api" || caller == "ledger-service" || caller == "operator" || caller == "monitor"
	if !known {
		return false
	}
	if path == "/healthz" && method == http.MethodGet {
		return true
	}
	if service == "coordinator" {
		switch path {
		case "/internal/peer-message":
			return isPeer(caller) && method == http.MethodPost
		case "/api/credentials":
			return caller == "payment-api" && method == http.MethodPost
		case "/api/epoch/authorization":
			return caller == "ledger-service" && method == http.MethodGet
		case "/metrics":
			return (caller == "monitor" || caller == "operator") && method == http.MethodGet
		default:
			return caller == "operator"
		}
	}
	if isPeer(service) {
		return caller == "coordinator"
	}
	if service == "normal-iam" {
		return (caller == "payment-api" && method == http.MethodPost && path == "/token") || (caller == "coordinator" && strings.HasPrefix(path, "/admin/"))
	}
	if service == "ledger-service" {
		return caller == "payment-api" && method == http.MethodPost && path == "/transactions"
	}
	if service == "payment-api" {
		return (caller == "operator" && method == http.MethodPost && path == "/api/pay") || (caller == "coordinator" && strings.HasPrefix(path, "/admin/"))
	}
	return false
}

func (s *Security) Handler(next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host {
			Error(w, http.StatusForbidden, errors.New("cross-origin service requests are disabled"))
			return
		}
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			Error(w, http.StatusUnauthorized, errors.New("verified client certificate required"))
			return
		}
		id, err := certificateIdentity(r.TLS.VerifiedChains[0][0])
		if err != nil || !allowed(s.identity, id, r.Method, r.URL.Path) {
			Error(w, http.StatusForbidden, errors.New("service identity is not authorized for this route"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func Serve(ctx context.Context, addr string, handler http.Handler, security *Security) error {
	srv := &http.Server{Addr: addr, Handler: security.Handler(handler), ReadHeaderTimeout: 3 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10}
	if security != nil {
		srv.TLSConfig = security.ServerTLS()
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
		case <-done:
			return
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	var err error
	if security != nil {
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
