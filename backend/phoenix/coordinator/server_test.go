package coordinator

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/apps/ledger"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
)

var testSeeds = map[string]string{"peer-1": "zjPGJV_-bBTE1wymZYSDdnxRmQu5p2Rtgv4VzWImvYQ", "peer-2": "017E1LFgoFXPaBlBvJi7uJ324Orp_kIXJpD6z1395Ms", "peer-3": "PJr_bVnAvcbZbLa9t2122YKa99gkGIIwLKaZ3CxQnEU", "peer-4": "mAoXdyB47y-RP9JCnhVRBg6z12Gb7mkH77bjZ7HeQh4", "peer-5": "skhC3GlydSKgcC4B8s__8ITTms4ESpj0j8VpSsGlGa0"}

func postJSON(t *testing.T, url string, v any) (int, []byte) {
	t.Helper()
	b, _ := json.Marshal(v)
	r, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	out, _ := io.ReadAll(r.Body)
	return r.StatusCode, out
}
func TestFivePeerRecoveryAndCredential(t *testing.T) {
	urls := map[string]string{}
	servers := []*httptest.Server{}
	for id, seed := range testSeeds {
		p := peer.New(id, "http://unused", seed)
		ts := httptest.NewServer(p.Handler())
		servers = append(servers, ts)
		urls[id] = ts.URL
	}
	defer func() {
		for _, x := range servers {
			x.Close()
		}
	}()
	s := New(Config{PeerURLs: urls, Threshold: 3, EpochTTL: time.Minute, CredentialTTL: 30 * time.Second, IAMURL: "http://unused", PaymentURL: "http://unused"})
	coord := httptest.NewServer(s.Handler())
	defer coord.Close()
	for id, seed := range testSeeds {
		priv, _ := phoenixcrypto.PrivateFromSeed(seed)
		m, _ := protocol.New("PEER_HEARTBEAT", id, "", "", 1, map[string]string{"integrity": "OK"}, priv, time.Now())
		status, body := postJSON(t, coord.URL+"/internal/peer-message", m)
		if status != 200 {
			t.Fatalf("heartbeat %s: %d %s", id, status, body)
		}
	}
	witnessCapsule(t, s)
	status, body := postJSON(t, coord.URL+"/api/recovery/declare", nil)
	if status != 201 {
		t.Fatalf("declare: %d %s", status, body)
	}
	if status, _ = postJSON(t, coord.URL+"/api/recovery/vote/peer-1", nil); status != 200 {
		t.Fatal("peer 1 vote failed")
	}
	if status, body = postJSON(t, coord.URL+"/api/actions/replay-old-vote", nil); status != 200 {
		t.Fatalf("real vote replay was not rejected: %d %s", status, body)
	}
	if status, body = postJSON(t, coord.URL+"/api/actions/rogue-peer", nil); status != 200 {
		t.Fatalf("rogue signed admission was not rejected: %d %s", status, body)
	}
	if status, _ = postJSON(t, coord.URL+"/api/recovery/vote/peer-2", nil); status != 200 {
		t.Fatal("peer 2 vote failed")
	}
	s.mu.RLock()
	if s.epoch.Status != domain.EpochVoting {
		s.mu.RUnlock()
		t.Fatal("two votes activated recovery")
	}
	s.mu.RUnlock()
	status, _ = postJSON(t, coord.URL+"/api/recovery/vote/peer-6", nil)
	if status != 403 {
		t.Fatalf("unknown peer vote status %d", status)
	}
	if status, body = postJSON(t, coord.URL+"/api/recovery/vote/peer-3", nil); status != 200 {
		t.Fatalf("third vote: %s", body)
	}
	s.mu.RLock()
	if s.epoch.Status != domain.EpochActive {
		s.mu.RUnlock()
		t.Fatal("three votes did not activate")
	}
	s.mu.RUnlock()
	bad := map[string]any{"workload_id": "payment-api", "image_digest": "sha256:tampered", "config_hash": "sha256:payment-config-v1", "audience": "ledger-service", "permissions": []string{"ledger:write"}}
	if status, _ = postJSON(t, coord.URL+"/api/credentials", bad); status != 403 {
		t.Fatal("tampered workload received credential")
	}
	good := map[string]any{"workload_id": "payment-api", "image_digest": "sha256:demo-payment-v1", "config_hash": "sha256:payment-config-v1", "audience": "ledger-service", "permissions": []string{"ledger:write"}}
	status, body = postJSON(t, coord.URL+"/api/credentials", good)
	if status != 200 {
		t.Fatalf("credential: %d %s", status, body)
	}
	var cred struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &cred); err != nil {
		t.Fatal(err)
	}
	led := httptest.NewServer(ledger.New(coord.URL, "").Handler())
	defer led.Close()
	request := func() *http.Response {
		req, _ := http.NewRequest(http.MethodPost, led.URL+"/transactions", bytes.NewReader([]byte(`{"amount":42}`)))
		req.Header.Set("Authorization", "Bearer "+cred.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	resp := request()
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("ledger rejected valid recovery identity: %d", resp.StatusCode)
	}
	status, _ = postJSON(t, coord.URL+"/api/actions/burn-epoch", nil)
	if status != 200 {
		t.Fatal("burn failed")
	}
	resp = request()
	resp.Body.Close()
	if resp.StatusCode == 201 {
		t.Fatal("revoked credential remained valid")
	}
}

func TestFaultControlsReportTargetFailure(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "target unavailable", http.StatusServiceUnavailable)
	}))
	defer target.Close()
	s := New(Config{PeerURLs: map[string]string{"peer-5": target.URL}, Threshold: 3, IAMURL: target.URL, PaymentURL: target.URL})
	coord := httptest.NewServer(s.Handler())
	defer coord.Close()
	for _, action := range []string{"tamper-workload", "kill-peer", "restore-peer", "reset"} {
		status, body := postJSON(t, coord.URL+"/api/actions/"+action, nil)
		if status != http.StatusBadGateway {
			t.Errorf("%s reported success for failed target: %d %s", action, status, body)
		}
	}
}

func TestPeerRestoreRequiresSignedHeartbeat(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	s := New(Config{PeerURLs: map[string]string{"peer-5": target.URL}, Threshold: 3})
	if err := s.setPeerOnline("peer-5", true); err != nil {
		t.Fatal(err)
	}
	if s.peers["peer-5"].Status == domain.PeerVerified {
		t.Fatal("admin restore must not establish cryptographic membership liveness")
	}
}
