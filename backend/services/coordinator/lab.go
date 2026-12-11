package coordinator

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/gossip"
	"github.com/phoenixmesh/phoenixmesh/internal/lifecycle"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/verify"
)

// LabScenarios are the eight lab-only simulations (§21.1). Each changes an input;
// every reaction is the real code path. All effects are marked simulated.
var LabScenarios = []string{"compromise-iam", "tamper-workload", "excess-privilege", "rogue-peer", "replay-old-vote", "peer-offline", "peer-online", "byzantine-equivocation"}

type LabResult struct {
	Scenario  string `json:"scenario"`
	Simulated bool   `json:"simulated"`
	Outcome   string `json:"outcome"`
	Detail    any    `json:"detail,omitempty"`
}

func (c *Coordinator) labAudit(op, typ string, payload map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	payload["simulated"] = true
	c.auditLocked(typ, op, true, payload)
}

// RunLab executes one scenario (lab mode only; checked by the route).
func (c *Coordinator) RunLab(ctx context.Context, op, scenario string) (LabResult, error) {
	if !c.o.Lab {
		return LabResult{}, errors.New("lab mode is off")
	}
	res := LabResult{Scenario: scenario, Simulated: true}
	switch scenario {
	case "compromise-iam", "tamper-workload", "excess-privilege":
		target := map[string]string{"compromise-iam": "normal-iam", "tamper-workload": "payment-api", "excess-privilege": "payment-api"}[scenario]
		if c.o.LabService == nil {
			return res, errors.New("lab service hook not configured")
		}
		if err := c.o.LabService(ctx, target, scenario); err != nil {
			res.Outcome = "observed: " + err.Error()
		} else {
			res.Outcome = "input applied to " + target
		}
		c.labAudit(op, "LAB_"+upper(scenario), map[string]any{"target": target, "outcome": res.Outcome})
	case "rogue-peer":
		_, key, err := sig.NewKey()
		if err != nil {
			return res, err
		}
		_, data, err := gossip.New(key, "peer-6", gossip.Heartbeat, time.Now().UnixNano(), c.bundle().Manifest.Version, map[string]string{"claim": "recovery-signer"}, c.o.Now())
		if err != nil {
			return res, err
		}
		var env gossip.Envelope
		_ = jsonUnmarshal(data, &env)
		verr := gossip.Verify(c.bundle(), env, c.o.Now())
		if verr == nil {
			return res, errors.New("SECURITY FAILURE: an unregistered peer's message was accepted")
		}
		res.Outcome, res.Detail = "rejected by the real gossip verifier", verr.Error()
		c.labAudit(op, "LAB_ROGUE_PEER_REJECTED", map[string]any{"reason": verr.Error()})
	case "replay-old-vote":
		c.mu.Lock()
		var old *proto.SignedVote
		var target *Incident
		for _, in := range c.sortedIncidentsLocked() {
			if in.Authorization == nil {
				continue
			}
			if target == nil && !lifecycle.Terminal(in.Status) {
				target = in
			} else if old == nil && len(in.Votes) > 0 && lifecycle.Terminal(in.Status) {
				for _, v := range in.Votes {
					vv := v
					old = &vv
					break
				}
			}
		}
		if old == nil || target == nil {
			c.mu.Unlock()
			return res, errors.New("needs one finished epoch with votes and one live epoch")
		}
		verr := verify.Vote(c.bundle(), *target.Authorization, *old)
		c.mu.Unlock()
		if verr == nil {
			return res, errors.New("SECURITY FAILURE: an old vote verified for a new authorization")
		}
		res.Outcome, res.Detail = "rejected: vote is bound to a different authorization", verr.Error()
		c.labAudit(op, "LAB_REPLAY_REJECTED", map[string]any{"from_epoch": old.Vote.EpochID, "to_epoch": target.EpochID, "reason": verr.Error()})
	case "peer-offline", "peer-online":
		flag := map[string]string{"peer-offline": "offline", "peer-online": "online"}[scenario]
		if err := c.o.Peers.Lab(ctx, "peer-5", flag); err != nil {
			return res, err
		}
		res.Outcome = "peer-5 " + flag + " (simulated input; the peer really refuses requests and drops gossip)"
		c.labAudit(op, "LAB_PEER_"+upper(flag), map[string]any{"peer": "peer-5"})
	case "byzantine-equivocation":
		return c.labEquivocation(ctx, op)
	case "reset":
		for _, p := range c.bundle().Manifest.Peers {
			_ = c.o.Peers.Lab(ctx, p.ID, "online")
			_ = c.o.Peers.Lab(ctx, p.ID, "honest")
		}
		if c.o.LabService != nil {
			_ = c.o.LabService(ctx, "normal-iam", "reset")
			_ = c.o.LabService(ctx, "payment-api", "reset")
		}
		res.Outcome = "lab inputs cleared; membership, quarantine and revocations are unchanged (never reset)"
		c.labAudit(op, "LAB_RESET", map[string]any{})
	default:
		return res, fmt.Errorf("unknown scenario %q", scenario)
	}
	return res, nil
}

// labEquivocation makes peer-2 Byzantine and simulates a malicious coordinator
// sending a second, conflicting authorization for the live epoch. Honest peers
// refuse (rules 1–2); peer-2 signs both; honest peers build an EQUIVOCATION_PROOF,
// quarantine peer-2 and revoke both authorizations — all real code paths.
func (c *Coordinator) labEquivocation(ctx context.Context, op string) (LabResult, error) {
	res := LabResult{Scenario: "byzantine-equivocation", Simulated: true}
	c.mu.Lock()
	var in *Incident
	for _, x := range c.sortedIncidentsLocked() {
		if x.Authorization != nil && (x.Status == lifecycle.Active || x.Status == lifecycle.Degraded || x.Status == lifecycle.Authorized) {
			in = x
			break
		}
	}
	if in == nil {
		c.mu.Unlock()
		return res, errors.New("needs a live epoch (run an approved recovery first)")
	}
	if _, voted := in.Votes["peer-2"]; !voted {
		c.mu.Unlock()
		return res, errors.New("peer-2 must have voted on the live epoch")
	}
	alt := *in.Authorization
	alt.Variant = "lab-conflicting-authorization"
	pub, _, _ := sig.NewKey()
	alt.IssuerPublicKey = sig.EncodePublic(pub)
	prop := proto.Proposal{Authorization: alt, Declaration: in.Declaration, Approval: *in.Approval}
	peers := c.bundle().Manifest.Peers
	c.mu.Unlock()
	c.labAudit(op, "LAB_MALICIOUS_COORDINATOR_PROPOSAL", map[string]any{"epoch_id": alt.EpochID, "conflicting_authorization_hash": alt.Hash()})
	if err := c.o.Peers.Lab(ctx, "peer-2", "byzantine"); err != nil {
		return res, err
	}
	signed := map[string]string{}
	for _, p := range peers {
		cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		_, err := c.o.Peers.Propose(cctx, p.ID, prop)
		cancel()
		if err != nil {
			signed[p.ID] = "refused: " + err.Error()
		} else {
			signed[p.ID] = "SIGNED"
		}
	}
	_ = c.o.Peers.Lab(ctx, "peer-2", "honest")
	ids := make([]string, 0, len(signed))
	for id := range signed {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	res.Outcome = "conflicting authorization sent; watch Peer Network and Recovery for the equivocation proof, quarantine and revocations"
	res.Detail = signed
	return res, nil
}

func upper(s string) string {
	b := []byte(s)
	for i, ch := range b {
		switch {
		case ch >= 'a' && ch <= 'z':
			b[i] = ch - 32
		case ch == '-':
			b[i] = '_'
		}
	}
	return string(b)
}
