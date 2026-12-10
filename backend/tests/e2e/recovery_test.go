package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/phoenixmesh/phoenixmesh/apps/ledger"
	"github.com/phoenixmesh/phoenixmesh/apps/normaliam"
	"github.com/phoenixmesh/phoenixmesh/apps/payment"
	"github.com/phoenixmesh/phoenixmesh/phoenix/coordinator"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"github.com/phoenixmesh/phoenixmesh/phoenix/protocol"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

var seeds = map[string]string{"peer-1": "zjPGJV_-bBTE1wymZYSDdnxRmQu5p2Rtgv4VzWImvYQ", "peer-2": "017E1LFgoFXPaBlBvJi7uJ324Orp_kIXJpD6z1395Ms", "peer-3": "PJr_bVnAvcbZbLa9t2122YKa99gkGIIwLKaZ3CxQnEU", "peer-4": "mAoXdyB47y-RP9JCnhVRBg6z12Gb7mkH77bjZ7HeQh4", "peer-5": "skhC3GlydSKgcC4B8s__8ITTms4ESpj0j8VpSsGlGa0"}

func post(t *testing.T, url string, v any) (int, []byte) {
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
func TestIAMFailureRecoveryAndBurn(t *testing.T) {
	iam := httptest.NewServer(normaliam.New(time.Second).Handler())
	defer iam.Close()
	peerURLs := map[string]string{}
	var peerServers []*httptest.Server
	for id, seed := range seeds {
		ts := httptest.NewServer(peer.New(id, "unused", seed).Handler())
		peerServers = append(peerServers, ts)
		peerURLs[id] = ts.URL
	}
	defer func() {
		for _, s := range peerServers {
			s.Close()
		}
	}()
	state := coordinator.New(coordinator.Config{IAMURL: iam.URL, PeerURLs: peerURLs, Threshold: 3, EpochTTL: time.Minute, CredentialTTL: 10 * time.Second})
	coord := httptest.NewServer(state.Handler())
	defer coord.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	state.Start(ctx)
	for id, seed := range seeds {
		priv, _ := phoenixcrypto.PrivateFromSeed(seed)
		m, _ := protocol.New("PEER_HEARTBEAT", id, "", "", 1, map[string]string{"integrity": "OK"}, priv, time.Now())
		if status, body := post(t, coord.URL+"/internal/peer-message", m); status != 200 {
			t.Fatalf("heartbeat: %s", body)
		}
	}
	ledgerServer := httptest.NewServer(ledger.New(coord.URL, "").Handler())
	defer ledgerServer.Close()
	paymentServer := httptest.NewServer(payment.New(iam.URL, coord.URL, ledgerServer.URL).Handler())
	defer paymentServer.Close()
	if status, body := post(t, paymentServer.URL+"/api/pay", nil); status != 201 {
		t.Fatalf("healthy payment failed: %d %s", status, body)
	}
	post(t, iam.URL+"/admin/compromise", nil)
	time.Sleep(1200 * time.Millisecond)
	if status, _ := post(t, paymentServer.URL+"/api/pay", nil); status == 201 {
		t.Fatal("payment survived expired IAM credential without recovery")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, body := httpGet(t, coord.URL+"/api/state")
		if status == 200 && bytes.Contains(body, []byte(`"status":"KNOWN_GOOD"`)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("capsule witness quorum not reached: %s", body)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if status, body := post(t, coord.URL+"/api/recovery/declare", nil); status != 201 {
		t.Fatalf("declare: %s", body)
	}
	for _, id := range []string{"peer-1", "peer-2"} {
		if status, _ := post(t, coord.URL+"/api/recovery/vote/"+id, nil); status != 200 {
			t.Fatal("vote failed")
		}
	}
	if status, _ := post(t, paymentServer.URL+"/api/pay", nil); status == 201 {
		t.Fatal("2-of-5 recovered application")
	}
	if status, body := post(t, coord.URL+"/api/recovery/vote/peer-3", nil); status != 200 {
		t.Fatalf("third vote: %s", body)
	}
	if status, body := post(t, paymentServer.URL+"/api/pay", nil); status != 201 || !bytes.Contains(body, []byte("RECOVERY_EPOCH")) {
		t.Fatalf("recovery payment failed: %d %s", status, body)
	}
	post(t, coord.URL+"/api/actions/burn-epoch", nil)
	if status, _ := post(t, paymentServer.URL+"/api/pay", nil); status == 201 {
		t.Fatal("payment accepted after epoch burn")
	}
}
func httpGet(t *testing.T, url string) (int, []byte) {
	t.Helper()
	r, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, b
}
