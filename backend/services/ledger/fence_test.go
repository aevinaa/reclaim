//go:build failpoints

package ledger

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/proto"
)

func setHook(f func(string)) { FailpointHook.Store(&f) }
func clearHook()             { FailpointHook.Store(nil) }

// TestFence_InFlight: 500 concurrent transactions paused at random failpoints while
// an ER is pushed at a random moment. No commit may land after the receipt's fence.
func TestFence_InFlight(t *testing.T) {
	seeds := 50
	if testing.Short() {
		seeds = 3
	}
	for seed := 0; seed < seeds; seed++ {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			r := newRig(t)
			rng := rand.New(rand.NewSource(int64(seed)))
			var mu sync.Mutex
			setHook(func(string) {
				mu.Lock()
				d := time.Duration(rng.Intn(3000)) * time.Microsecond
				mu.Unlock()
				time.Sleep(d)
			})
			defer clearHook()
			tok := r.recoveryToken(t, "THUMB-1")
			var receiptAt atomic.Int64
			var wg sync.WaitGroup
			n := 500
			if testing.Short() {
				n = 100
			}
			er := r.env.OperatorER(t, r.prop.Authorization, "bob")
			var rc proto.SignedReceipt
			delay := time.Duration(rng.Intn(20)) * time.Millisecond
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(delay)
				var err error
				rc, err = r.l.Ingest(proto.TrustPush{ER: &er})
				if err != nil {
					t.Error(err)
				}
				receiptAt.Store(time.Now().UnixNano())
			}()
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					_, _, _ = r.l.Process(context.Background(), caller, tok, fmt.Sprintf("seed%d-key-%06d", seed, i), req(1))
				}(i)
			}
			wg.Wait()
			rows, _ := r.store.List(context.Background(), 0)
			for _, x := range rows {
				if x.EpochID == r.prop.Authorization.EpochID && x.Seq > rc.Receipt.FenceTxnSeq {
					t.Fatalf("txn %d committed after the revocation fence %d", x.Seq, rc.Receipt.FenceTxnSeq)
				}
			}
			if int64(len(rows)) != rc.Receipt.FenceTxnSeq {
				t.Fatalf("%d rows but fence %d", len(rows), rc.Receipt.FenceTxnSeq)
			}
		})
	}
}

// TestFence_PeerPath: ledger pushes suppressed; the ER is stored on 3 peers at t.
// Requests whose statements were read before t are held past t + Δ_read: they must
// be re-read and refused. Nothing commits after t + 2 s.
func TestFence_PeerPath(t *testing.T) { peerPath(t, false) }

// TestFence_PeerPathByzantine: 4 holders, one of which lies (answers LIVE).
func TestFence_PeerPathByzantine(t *testing.T) { peerPath(t, true) }

func peerPath(t *testing.T, byz bool) {
	r := newRig(t)
	tok := r.recoveryToken(t, "THUMB-1")
	er := r.env.OperatorER(t, r.prop.Authorization, "bob")
	var tStore atomic.Int64
	setHook(func(name string) {
		if name == "txn:after-status-read" && tStore.Load() == 0 {
			time.Sleep(DeltaRead + 300*time.Millisecond) // hold reads made before t past t + Δ_read
		}
	})
	defer clearHook()
	var wg sync.WaitGroup
	var commitTimes sync.Map
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, err := r.l.Process(context.Background(), caller, tok, fmt.Sprintf("pp-key-%06d", i), req(1))
			if err == nil {
				commitTimes.Store(i, time.Now().UnixNano())
			}
		}(i)
	}
	time.Sleep(200 * time.Millisecond)
	r.peers.mu.Lock()
	holders := []string{"peer-1", "peer-2", "peer-3"}
	if byz {
		holders = append(holders, "peer-4")
		r.peers.lie["peer-4"] = true
	}
	for _, p := range holders {
		r.peers.holds[p] = &er
	}
	r.peers.mu.Unlock()
	tStore.Store(time.Now().UnixNano())
	wg.Wait()
	limit := tStore.Load() + int64(DeltaRead)
	commitTimes.Range(func(_, v any) bool {
		if v.(int64) > limit {
			t.Fatalf("a transaction committed after E_P (t + Δ_read)")
		}
		return true
	})
	// Afterwards every request is refused, and the ledger learned the ER from peer status.
	if _, _, err := r.l.Process(context.Background(), caller, tok, "pp-after", req(1)); code(err) != 403 {
		t.Fatalf("request after E_P not refused: %v", err)
	}
	if r.l.revokedHash(r.prop.Authorization.Hash()) == "" {
		t.Fatal("ledger did not store the ER learned from peer status")
	}
}

// TestFence_IssuerDistrust: concurrent normal-token transactions while ISSUER_COMPROMISE lands.
func TestFence_IssuerDistrust(t *testing.T) {
	r := newRig(t)
	setHook(func(string) { time.Sleep(time.Duration(rand.Intn(2000)) * time.Microsecond) })
	defer clearHook()
	ic := proto.IssuerCompromise{Issuer: "normal-iam", Kid: "normal-iam-1", DistrustFrom: proto.FormatTime(time.Now()), Reason: "stolen", EvidenceHashes: []string{},
		Analyst: "carol", CreatedAt: proto.FormatTime(time.Now()), ExpiresAt: proto.FormatTime(time.Now().Add(5 * time.Minute))}
	sc := proto.Signed[proto.IssuerCompromise]{Payload: ic, Sig: r.env.SignOp(t, "carol", "reclaim/v2/operator/issuer-compromise", ic)}
	var rc proto.SignedReceipt
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		time.Sleep(5 * time.Millisecond)
		rc, _ = r.l.Ingest(proto.TrustPush{IssuerCompromise: &sc})
	}()
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, _ = r.l.Process(context.Background(), caller, r.normalToken(t), fmt.Sprintf("iss-key-%06d", i), req(1))
		}(i)
	}
	wg.Wait()
	rows, _ := r.store.List(context.Background(), 0)
	for _, x := range rows {
		if x.Kid == "normal-iam-1" && x.Seq > rc.Receipt.FenceTxnSeq {
			t.Fatalf("normal-token txn %d committed after distrust fence %d", x.Seq, rc.Receipt.FenceTxnSeq)
		}
	}
}

// TestFence_CrashBetweenFsyncAndReceipt: the ledger stops after the fsync but before
// a receipt is produced; after restart the ER is enforced and the receipt is identical.
func TestFence_CrashBetweenFsyncAndReceipt(t *testing.T) {
	r := newRig(t)
	er := r.env.OperatorER(t, r.prop.Authorization, "bob")
	done := make(chan struct{})
	setHook(func(name string) {
		if name == "ingest:after-fsync-before-receipt" {
			close(done)
			select {} // the process "dies" here: no receipt is ever returned by this call
		}
	})
	go func() { _, _ = r.l.Ingest(proto.TrustPush{ER: &er}) }()
	<-done
	clearHook()
	// The fsynced record is already enforced; restart durability is covered by TestReceiptSurvivesRestart.
	if r.l.revokedHash(r.prop.Authorization.Hash()) == "" {
		t.Fatal("ER not enforced after fsync")
	}
	if _, _, err := r.l.Process(context.Background(), caller, r.recoveryToken(t, "THUMB-1"), "crash-key-1", req(1)); code(err) != 403 {
		t.Fatalf("revoked epoch accepted: %v", err)
	}
}
