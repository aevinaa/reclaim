package httpx_test

import (
	"crypto/tls"
	"crypto/x509"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/testpki"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestMTLSIdentityAndRouteEnforcement(t *testing.T) {
	ca := testpki.New(t)
	security := ca.Security(t, "coordinator", nil)
	server := httptest.NewUnstartedServer(security.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = security.ServerTLS()
	server.StartTLS()
	defer server.Close()
	for _, test := range []struct {
		name, identity, method, path, expected string
		status                                 int
	}{
		{"operator controls", "operator", "POST", "/api/recovery/declare", "coordinator", 204},
		{"peer cannot control", "peer-1", "POST", "/api/recovery/declare", "coordinator", 403},
		{"peer heartbeat", "peer-1", "POST", "/internal/peer-message", "coordinator", 204},
		{"payment issuance", "payment-api", "POST", "/api/credentials", "coordinator", 204},
		{"operator cannot impersonate workload", "operator", "POST", "/api/credentials", "coordinator", 403},
		{"unknown signed identity", "outsider", "GET", "/healthz", "coordinator", 403},
		{"wrong remote identity", "operator", "GET", "/healthz", "normal-iam", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := ca.Security(t, test.identity, map[string]string{server.URL: test.expected}).Client(time.Second)
			r, _ := http.NewRequest(test.method, server.URL+test.path, nil)
			resp, err := client.Do(r)
			if test.status == 0 {
				if err == nil {
					resp.Body.Close()
					t.Fatal("wrong service identity accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != test.status {
				t.Fatalf("got %d, want %d", resp.StatusCode, test.status)
			}
		})
	}
	files := ca.Files(t, "operator")
	pem, err := os.ReadFile(files.CA)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	noCert := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	if resp, err := noCert.Get(server.URL + "/healthz"); err == nil {
		resp.Body.Close()
		t.Fatal("missing client certificate accepted")
	}
	otherCA := testpki.New(t)
	otherFiles := otherCA.Files(t, "operator")
	otherFiles.CA = files.CA
	// LoadSecurity itself rejects a leaf not signed by the configured trust root.
	if _, err := httpx.LoadSecurity(otherFiles, "operator", nil); err == nil {
		t.Fatal("untrusted own certificate accepted")
	}
	client := ca.Security(t, "operator", map[string]string{server.URL: "coordinator"}).Client(time.Second)
	if resp, err := client.Get("http://127.0.0.1/healthz"); err == nil {
		resp.Body.Close()
		t.Fatal("HTTP downgrade accepted")
	}
	req, _ := http.NewRequest("POST", server.URL+"/api/recovery/declare", nil)
	req.Header.Set("Origin", "https://untrusted.example")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatal("cross-origin control request accepted")
	}
}

func TestTLSConfigurationRejectsPlaintextTargets(t *testing.T) {
	ca := testpki.New(t)
	files := ca.Files(t, "coordinator")
	if _, err := httpx.LoadSecurity(files, "coordinator", map[string]string{"http://peer-1:8080": "peer-1"}); err == nil {
		t.Fatal("HTTP target accepted")
	}
	if _, err := httpx.LoadSecurity(files, "peer-1", nil); err == nil {
		t.Fatal("wrong own identity accepted")
	}
}
