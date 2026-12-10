package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/phoenixmesh/phoenixmesh/apps/ledger"
	"github.com/phoenixmesh/phoenixmesh/apps/normaliam"
	"github.com/phoenixmesh/phoenixmesh/apps/payment"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/testpki"
	"github.com/phoenixmesh/phoenixmesh/phoenix/coordinator"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"github.com/phoenixmesh/phoenixmesh/phoenix/peer"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMTLSRecoveryWithProvisionedKeys(t *testing.T) {
	t.Setenv("MESH_LISTEN_ADDR", "/ip4/127.0.0.1/tcp/0")
	t.Setenv("MESH_BOOTSTRAP", "")
	t.Setenv("MESH_ADVERTISE_ADDRS", "")
	t.Setenv("MESH_MDNS_ENABLED", "false")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ca := testpki.New(t)
	urls, targets := map[string]string{}, map[string]string{}
	ids := []string{"normal-iam", "coordinator", "payment-api", "ledger-service", "peer-1", "peer-2", "peer-3", "peer-4", "peer-5"}
	// Reserve all addresses together so the selected ephemeral ports are unique.
	listeners := []net.Listener{}
	for _, id := range ids {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		urls[id] = "https://" + listener.Addr().String()
		targets[urls[id]] = id
	}
	defer func() {
		for _, listener := range listeners {
			listener.Close()
		}
	}()
	client := ca.Security(t, "operator", targets).Client(time.Second)
	members, keys, seedValues, peerURLs := map[string]domain.Peer{}, map[string]ed25519.PublicKey{}, map[string]string{}, map[string]string{}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("peer-%d", i)
		pub, priv, err := phoenixcrypto.NewKey()
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = pub
		members[id] = domain.Peer{ID: id, PublicKey: phoenixcrypto.EncodePublic(pub), Status: domain.PeerOffline, RecoveryParticipant: true, Roles: []string{"SIGNER", "WITNESS"}}
		seedValues[id] = base64.RawURLEncoding.EncodeToString(priv.Seed())
		peerURLs[id] = urls[id]
	}
	normalPub, normalPriv, _ := phoenixcrypto.NewKey()
	_, auditPriv, _ := phoenixcrypto.NewKey()
	state := coordinator.New(coordinator.Config{IAMURL: urls["normal-iam"], PaymentURL: urls["payment-api"], PeerURLs: peerURLs, OPAURL: "embedded", Threshold: 3, EpochTTL: time.Minute, CredentialTTL: 10 * time.Second, Members: members, MemberKeys: keys, AuditPrivate: auditPriv})
	type runner interface {
		Run(context.Context, string, ...*httpx.Security) error
	}
	services := map[string]runner{
		"normal-iam":     normaliam.NewWithKey(normalPriv, time.Second),
		"coordinator":    state,
		"payment-api":    payment.New(urls["normal-iam"], urls["coordinator"], urls["ledger-service"]),
		"ledger-service": ledger.New(urls["coordinator"], "", ledger.Config{MemberKeys: keys, NormalPublic: normalPub}),
	}
	for id, seed := range seedValues {
		services[id] = peer.New(id, urls["coordinator"], seed, keys)
	}
	errors := make(chan error, len(services))
	started := 0
	defer func() {
		cancel()
		for i := 0; i < started; i++ {
			select {
			case err := <-errors:
				if err != nil {
					t.Errorf("service shutdown: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("service did not shut down")
			}
		}
	}()
	for i, id := range ids {
		security := ca.Security(t, id, targets)
		listeners[i].Close()
		started++
		go func(id string) { errors <- services[id].Run(ctx, strings.TrimPrefix(urls[id], "https://"), security) }(id)
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp, err := client.Get(urls[id] + "/healthz")
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode == 200 {
					break
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not become healthy", id)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	request := func(method, address string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, address, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}
	if status, body := request("POST", urls["payment-api"]+"/api/pay"); status != 201 {
		t.Fatalf("normal payment: %d %s", status, body)
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		_, body := request("GET", urls["coordinator"]+"/api/state")
		var out struct {
			Peers    []domain.Peer         `json:"peers"`
			Capsules []domain.TrustCapsule `json:"capsules"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		verified := 0
		for _, p := range out.Peers {
			if p.Status == domain.PeerVerified {
				verified++
			}
		}
		if verified == 5 && len(out.Capsules) > 0 && out.Capsules[0].Status == "KNOWN_GOOD" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mTLS heartbeats/witnesses unavailable: %s", body)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if status, body := request("POST", urls["coordinator"]+"/api/actions/compromise-iam"); status != 200 {
		t.Fatalf("compromise: %s", body)
	}
	time.Sleep(1100 * time.Millisecond)
	if status, _ := request("POST", urls["payment-api"]+"/api/pay"); status == 201 {
		t.Fatal("payment accepted without recovery")
	}
	if status, body := request("POST", urls["coordinator"]+"/api/recovery/declare"); status != 201 {
		t.Fatalf("declare: %s", body)
	}
	for _, id := range []string{"peer-1", "peer-2"} {
		if status, body := request("POST", urls["coordinator"]+"/api/recovery/vote/"+id); status != 200 {
			t.Fatalf("vote: %s", body)
		}
	}
	if status, _ := request("POST", urls["payment-api"]+"/api/pay"); status == 201 {
		t.Fatal("two votes activated recovery")
	}
	if status, body := request("POST", urls["coordinator"]+"/api/recovery/vote/peer-3"); status != 200 {
		t.Fatalf("vote: %s", body)
	}
	if status, body := request("POST", urls["payment-api"]+"/api/pay"); status != 201 || !bytes.Contains(body, []byte("RECOVERY_EPOCH")) {
		t.Fatalf("recovery: %d %s", status, body)
	}
	if status, body := request("POST", urls["coordinator"]+"/api/actions/burn-epoch"); status != 200 {
		t.Fatalf("burn: %s", body)
	}
	if status, _ := request("POST", urls["payment-api"]+"/api/pay"); status == 201 {
		t.Fatal("burned credential accepted")
	}
}
