// Package verify holds the verification rules that peers, the coordinator and
// the ledger each apply independently against their own copy of the EA bundle
// (ARCHITECTURE_V2 §6.1 R1/R6, §7.2, §8, §9.3.1, §9.3.3).
package verify

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/proto"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

const (
	MaxDeclarationLifetime = 15 * time.Minute
	MaxRequestLifetime     = 10 * time.Minute
	DefaultSkew            = 30 * time.Second
)

func skew(b *ea.Bundle) time.Duration {
	if b.Trust.ClockSkewSec > 0 {
		return time.Duration(b.Trust.ClockSkewSec) * time.Second
	}
	return DefaultSkew
}

// Lifetime checks created/expires ordering, the maximum lifetime and expiry at now.
func Lifetime(created, expires string, max time.Duration, now time.Time, sk time.Duration) (time.Time, time.Time, error) {
	c, err := proto.ParseTime(created)
	if err != nil {
		return c, c, errors.New("invalid created_at")
	}
	e, err := proto.ParseTime(expires)
	if err != nil {
		return c, e, errors.New("invalid expires_at")
	}
	if !e.After(c) {
		return c, e, errors.New("expires_at must be after created_at")
	}
	if e.Sub(c) > max {
		return c, e, fmt.Errorf("lifetime %s exceeds maximum %s", e.Sub(c), max)
	}
	if c.After(now.Add(sk)) {
		return c, e, errors.New("created_at is in the future")
	}
	if !now.Before(e) {
		return c, e, errors.New("expired")
	}
	return c, e, nil
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func subset(sub, super []string) bool {
	m := map[string]bool{}
	for _, s := range super {
		m[s] = true
	}
	for _, s := range sub {
		if !m[s] {
			return false
		}
	}
	return true
}

func operatorKey(b *ea.Bundle, id, perm string) (ea.Operator, error) {
	o, _, err := b.Directory.ActiveOperator(id)
	if err != nil {
		return o, err
	}
	if !ea.HasPermission(o.Roles, perm) {
		return o, fmt.Errorf("operator %s lacks %s (roles from the EA directory)", id, perm)
	}
	return o, nil
}

// OperatorSigned verifies an operator signature against the directory key and permission.
func OperatorSigned(b *ea.Bundle, d sig.Domain, payload any, s proto.OperatorSignature, claimedID, perm string) error {
	if s.OperatorID != claimedID {
		return fmt.Errorf("signature is by %s but the payload names %s", s.OperatorID, claimedID)
	}
	o, err := operatorKey(b, claimedID, perm)
	if err != nil {
		return err
	}
	pub, err := sig.DecodePublic(o.SigningPublicKey)
	if err != nil {
		return err
	}
	return proto.VerifyOperator(pub, d, payload, s)
}

// Declaration verifies a signed declaration. checkExpiry=false lets an approved
// declaration be re-verified after its approval deadline (e.g. by the ledger).
func Declaration(b *ea.Bundle, sd proto.Signed[proto.Declaration], now time.Time, checkExpiry bool) error {
	d := sd.Payload
	if d.IncidentID == "" {
		return errors.New("declaration: missing incident_id")
	}
	if err := OperatorSigned(b, sig.OpDeclaration, d, sd.Sig, d.Initiator, "incident:declare"); err != nil {
		return fmt.Errorf("declaration: %w", err)
	}
	at := now
	if !checkExpiry {
		at, _ = proto.ParseTime(d.CreatedAt)
	}
	if _, _, err := Lifetime(d.CreatedAt, d.ExpiresAt, MaxDeclarationLifetime, at, skew(b)); err != nil {
		return fmt.Errorf("declaration: %w", err)
	}
	if !d.RequestsRecovery {
		return nil
	}
	if !ea.HasPermission(rolesOf(b, d.Initiator), "recovery:initiate") {
		return fmt.Errorf("declaration: operator %s lacks recovery:initiate", d.Initiator)
	}
	if d.Scope == nil || d.CapsuleHash == "" {
		return errors.New("declaration: a recovery request needs a capsule and a scope")
	}
	return scopeWithinCapsule(b, d.CapsuleHash, *d.Scope, d.MaxCredentialTTLSec, at)
}

func rolesOf(b *ea.Bundle, id string) []string {
	o, _ := b.Directory.Find(id)
	return o.Roles
}

func scopeWithinCapsule(b *ea.Bundle, capsuleHash string, s proto.Scope, ttl int64, now time.Time) error {
	c, ok := b.Capsule(capsuleHash)
	if !ok {
		return errors.New("capsule is not EA-provenanced")
	}
	if err := c.Valid(now); err != nil {
		return err
	}
	if len(s.Workloads) == 0 || !subset(s.Workloads, []string{c.Workload}) {
		return errors.New("scope workloads must be the capsule's workload")
	}
	if len(s.Permissions) == 0 || !subset(s.Permissions, c.AllowedActions) {
		return errors.New("scope permissions exceed the capsule's allowed actions")
	}
	if len(s.Resources) == 0 || !subset(s.Resources, b.Trust.ResourceNames) {
		return errors.New("scope resources are not known resources")
	}
	if ttl <= 0 || ttl > b.Trust.MaxCredentialTTLSec {
		return fmt.Errorf("credential TTL must be 1..%d s", b.Trust.MaxCredentialTTLSec)
	}
	return nil
}

// Approval verifies a signed approval against its declaration, including R1.
func Approval(b *ea.Bundle, sd proto.Signed[proto.Declaration], sa proto.Signed[proto.Approval], now time.Time, checkExpiry bool) error {
	a := sa.Payload
	d := sd.Payload
	if !d.RequestsRecovery {
		return errors.New("approval: the declaration does not request recovery")
	}
	if a.DeclarationHash != proto.Hash(d) || a.IncidentID != d.IncidentID || a.Initiator != d.Initiator {
		return errors.New("approval: does not reference this declaration")
	}
	if a.Approver == d.Initiator || sa.Sig.OperatorID == sd.Sig.OperatorID || sa.Sig.KeyFingerprint == sd.Sig.KeyFingerprint {
		return errors.New("approval: self-approval is not allowed (R1)")
	}
	if err := OperatorSigned(b, sig.OpApproval, a, sa.Sig, a.Approver, "recovery:approve"); err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	if a.CapsuleHash != d.CapsuleHash || d.Scope == nil || !sameSet(a.Scope.Workloads, d.Scope.Workloads) ||
		!sameSet(a.Scope.Resources, d.Scope.Resources) || !sameSet(a.Scope.Permissions, d.Scope.Permissions) {
		return errors.New("approval: capsule or scope differs from the declaration")
	}
	at := now
	if !checkExpiry {
		at, _ = proto.ParseTime(a.CreatedAt)
	}
	maxLife := time.Duration(b.Trust.MaxEpochLifetimeSec) * time.Second
	ac, _, err := Lifetime(a.CreatedAt, a.ExpiresAt, maxLife, at, skew(b))
	if err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	de, _ := proto.ParseTime(d.ExpiresAt)
	if ac.After(de) {
		return errors.New("approval: made after the declaration's approval deadline")
	}
	return nil
}

// Rejection verifies a signed rejection.
func Rejection(b *ea.Bundle, sd proto.Signed[proto.Declaration], sr proto.Signed[proto.Rejection], now time.Time) error {
	r := sr.Payload
	if r.DeclarationHash != proto.Hash(sd.Payload) || r.IncidentID != sd.Payload.IncidentID {
		return errors.New("rejection: does not reference this declaration")
	}
	if r.Approver == sd.Payload.Initiator {
		return errors.New("rejection: initiator cannot reject their own declaration")
	}
	if err := OperatorSigned(b, sig.OpRejection, r, sr.Sig, r.Approver, "recovery:approve"); err != nil {
		return fmt.Errorf("rejection: %w", err)
	}
	_, _, err := Lifetime(r.CreatedAt, r.ExpiresAt, MaxRequestLifetime, now, skew(b))
	return err
}

// Authorization checks that auth binds exactly the declaration and approval.
func Authorization(b *ea.Bundle, p proto.Proposal, now time.Time, checkExpiry bool) error {
	if err := Declaration(b, p.Declaration, now, false); err != nil {
		return err
	}
	if err := Approval(b, p.Declaration, p.Approval, now, checkExpiry); err != nil {
		return err
	}
	a := p.Authorization
	ap := p.Approval.Payload
	switch {
	case a.EpochID != ap.EpochID || a.IncidentID != ap.IncidentID:
		return errors.New("authorization: epoch or incident does not match the approval")
	case a.DeclarationHash != proto.Hash(p.Declaration.Payload) || a.ApprovalHash != proto.Hash(ap):
		return errors.New("authorization: declaration or approval hash mismatch")
	case a.TrustSnapshotHash != ap.CapsuleHash:
		return errors.New("authorization: capsule hash mismatch")
	case !sameSet(a.Workloads, ap.Scope.Workloads) || !sameSet(a.Resources, ap.Scope.Resources) || !sameSet(a.Permissions, ap.Scope.Permissions):
		return errors.New("authorization: scope differs from the approval")
	case a.ExpiresAt != ap.ExpiresAt:
		return errors.New("authorization: expiry differs from the approval")
	case a.MaxCredentialTTLSec <= 0 || a.MaxCredentialTTLSec > b.Trust.MaxCredentialTTLSec || a.MaxCredentialTTLSec != p.Declaration.Payload.MaxCredentialTTLSec:
		return errors.New("authorization: credential TTL out of bounds")
	}
	if _, err := sig.DecodePublic(a.IssuerPublicKey); err != nil {
		return errors.New("authorization: invalid issuer public key")
	}
	at := now
	if !checkExpiry {
		at, _ = proto.ParseTime(a.CreatedAt)
	}
	if _, _, err := Lifetime(a.CreatedAt, a.ExpiresAt, time.Duration(b.Trust.MaxEpochLifetimeSec)*time.Second+skew(b), at, skew(b)); err != nil {
		return fmt.Errorf("authorization: %w", err)
	}
	return nil
}

// VoteFor builds the vote body for auth by peer.
func VoteFor(a proto.Authorization, peerID string, now time.Time) proto.Vote {
	return proto.Vote{AuthorizationHash: a.Hash(), EpochID: a.EpochID, IncidentID: a.IncidentID, ApprovalHash: a.ApprovalHash,
		CapsuleHash: a.TrustSnapshotHash, ExpiresAt: a.ExpiresAt, PeerID: peerID, SignedAt: proto.FormatTime(now)}
}

// Vote verifies one vote's signature and binding to auth (not eligibility).
func Vote(b *ea.Bundle, a proto.Authorization, sv proto.SignedVote) error {
	v := sv.Vote
	if v.AuthorizationHash != a.Hash() || v.EpochID != a.EpochID || v.IncidentID != a.IncidentID ||
		v.ApprovalHash != a.ApprovalHash || v.CapsuleHash != a.TrustSnapshotHash || v.ExpiresAt != a.ExpiresAt {
		return fmt.Errorf("vote by %s is not bound to this authorization", v.PeerID)
	}
	p, ok := b.Manifest.Peer(v.PeerID)
	if !ok {
		return fmt.Errorf("vote by unknown peer %s", v.PeerID)
	}
	pub, err := sig.DecodePublic(p.PublicKey)
	if err != nil {
		return err
	}
	return sig.Verify(pub, sig.PeerEpochVote, v, sv.Signature)
}

// Eligible reports whether peer may count toward quorum now (§6.2).
func Eligible(b *ea.Bundle, peerID string, quarantined map[string]bool) error {
	p, ok := b.Manifest.Peer(peerID)
	switch {
	case !ok:
		return fmt.Errorf("%s not in manifest", peerID)
	case p.Status != ea.StatusActive:
		return fmt.Errorf("%s is %s", peerID, p.Status)
	case !p.Has(ea.CapSigner):
		return fmt.Errorf("%s lacks SIGNER", peerID)
	case quarantined[peerID]:
		return fmt.Errorf("%s is quarantined", peerID)
	}
	return nil
}

// CountVotes returns the distinct eligible peers with valid votes, counted against the current manifest.
func CountVotes(b *ea.Bundle, a proto.Authorization, votes []proto.SignedVote, quarantined map[string]bool) ([]string, []string) {
	seen := map[string]bool{}
	var ok, problems []string
	for _, sv := range votes {
		id := sv.Vote.PeerID
		if seen[id] {
			problems = append(problems, id+": duplicate vote")
			continue
		}
		if err := Vote(b, a, sv); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if err := Eligible(b, id, quarantined); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		seen[id] = true
		ok = append(ok, id)
	}
	sort.Strings(ok)
	return ok, problems
}

// Bundle verifies a complete epoch bundle: declaration, approval (R1), authorization
// bindings and at least 3 distinct eligible signers (§9.5.2 step 1).
func Bundle(b *ea.Bundle, bd proto.Bundle, quarantined map[string]bool, now time.Time) ([]string, error) {
	p := proto.Proposal{Authorization: bd.Authorization, Declaration: bd.Declaration, Approval: bd.Approval}
	if err := Authorization(b, p, now, false); err != nil {
		return nil, err
	}
	if bd.Authorization.MembershipVersion > b.Manifest.Version {
		return nil, errors.New("bundle references a newer manifest than this verifier holds")
	}
	signers, problems := CountVotes(b, bd.Authorization, bd.Votes, quarantined)
	if len(signers) < ea.Threshold {
		return signers, fmt.Errorf("only %d eligible signatures (need %d): %v", len(signers), ea.Threshold, problems)
	}
	return signers, nil
}

// Equivocation verifies a self-contained double-vote proof.
func Equivocation(b *ea.Bundle, p proto.EquivocationProof) error {
	if p.VoteA.Vote.PeerID != p.PeerID || p.VoteB.Vote.PeerID != p.PeerID {
		return errors.New("equivocation: votes are not by the accused peer")
	}
	if p.AuthA.Hash() == p.AuthB.Hash() {
		return errors.New("equivocation: both votes are for the same authorization")
	}
	if err := Vote(b, p.AuthA, p.VoteA); err != nil {
		return fmt.Errorf("equivocation: vote A: %w", err)
	}
	if err := Vote(b, p.AuthB, p.VoteB); err != nil {
		return fmt.Errorf("equivocation: vote B: %w", err)
	}
	if !proto.Overlaps(p.AuthA, p.AuthB) {
		return errors.New("equivocation: authorizations do not overlap in time")
	}
	return nil
}

// ER verifies an epoch-revocation statement from exactly one valid source (§9.3.1).
func ER(b *ea.Bundle, r proto.ER) error {
	if r.EpochID == "" || r.AuthorizationHash == "" {
		return errors.New("revocation: missing epoch or authorization hash")
	}
	switch r.Source {
	case proto.ERSourceOperator:
		if r.Operator == nil || r.Equivocation != nil || len(r.PeerVotes) > 0 {
			return errors.New("revocation: operator source must carry only an operator signature")
		}
		p := r.Operator.Payload
		if p.EpochID != r.EpochID || p.AuthorizationHash != r.AuthorizationHash {
			return errors.New("revocation: operator statement is for a different epoch")
		}
		// Expiry of the signing request is checked when it is first submitted; once
		// valid, a revocation stays valid forever.
		return OperatorSigned(b, sig.OpEpochRevocation, p, r.Operator.Sig, p.Revoker, "recovery:revoke")
	case proto.ERSourceEquivocation:
		if r.Equivocation == nil || r.Operator != nil || len(r.PeerVotes) > 0 {
			return errors.New("revocation: equivocation source must carry only a proof")
		}
		if r.Equivocation.AuthA.Hash() != r.AuthorizationHash && r.Equivocation.AuthB.Hash() != r.AuthorizationHash {
			return errors.New("revocation: proof does not involve this authorization")
		}
		return Equivocation(b, *r.Equivocation)
	case proto.ERSourcePeers:
		if r.Operator != nil || r.Equivocation != nil {
			return errors.New("revocation: peer source must carry only peer votes")
		}
		distinct := map[string]bool{}
		for _, sv := range r.PeerVotes {
			v := sv.Vote
			if v.EpochID != r.EpochID || v.AuthorizationHash != r.AuthorizationHash {
				return errors.New("revocation: peer vote for a different epoch")
			}
			switch v.EvidenceType {
			case proto.EvidenceConflicting, proto.EvidenceSignerQuarantine, proto.EvidenceCapsuleInvalid, proto.EvidenceIssuerCompromise:
			default:
				return fmt.Errorf("revocation: unknown evidence type %q", v.EvidenceType)
			}
			if v.EvidenceHash == "" {
				return errors.New("revocation: peer vote without evidence is not counted")
			}
			pub, _, err := b.Manifest.ActiveKey(v.PeerID)
			if err != nil {
				return fmt.Errorf("revocation: %w", err)
			}
			if err := sig.Verify(pub, sig.PeerRevocationVote, v, sv.Signature); err != nil {
				return fmt.Errorf("revocation: vote by %s: %w", v.PeerID, err)
			}
			distinct[v.PeerID] = true
		}
		if len(distinct) < 2 {
			return errors.New("revocation: needs evidence-backed votes from 2 distinct peers; a single peer cannot revoke")
		}
		return nil
	}
	return fmt.Errorf("revocation: unknown source %q", r.Source)
}

// IssuerCompromise verifies a signed ISSUER_COMPROMISE statement.
func IssuerCompromise(b *ea.Bundle, s proto.Signed[proto.IssuerCompromise], now time.Time) error {
	p := s.Payload
	if p.Kid == "" || p.Issuer != "normal-iam" {
		return errors.New("issuer compromise: issuer must be normal-iam with a kid")
	}
	df, err := proto.ParseTime(p.DistrustFrom)
	if err != nil || df.After(now.Add(skew(b))) {
		return errors.New("issuer compromise: distrust_from must be ≤ now")
	}
	return OperatorSigned(b, sig.OpIssuerCompromise, p, s.Sig, p.Analyst, "issuer:declare-compromise")
}

// Statement verifies a nonce-bound peer status statement (§9.3.3 step 3).
func Statement(b *ea.Bundle, ss proto.SignedStatement, nonce, epochID, authHash string, now time.Time) error {
	s := ss.Statement
	pub, _, err := b.Manifest.ActiveKey(s.PeerID)
	if err != nil {
		return err
	}
	if err := sig.Verify(pub, sig.PeerStatus, s, ss.Signature); err != nil {
		return err
	}
	if s.Nonce != nonce {
		return errors.New("statement nonce does not match")
	}
	if s.EpochID != epochID || s.AuthorizationHash != authHash {
		return errors.New("statement is for a different epoch")
	}
	if s.MembershipVersion != b.Manifest.Version {
		return fmt.Errorf("statement membership v%d differs from ledger v%d", s.MembershipVersion, b.Manifest.Version)
	}
	pt, err := proto.ParseTime(s.PeerTime)
	if err != nil {
		return errors.New("statement peer_time invalid")
	}
	if d := pt.Sub(now); d > skew(b) || d < -skew(b) {
		return fmt.Errorf("statement clock skew %s exceeds bound", d)
	}
	return nil
}
