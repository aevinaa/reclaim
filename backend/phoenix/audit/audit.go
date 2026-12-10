package audit

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
	"sync"
	"time"
)

type Chain struct {
	mu     sync.Mutex
	events []domain.AuditEvent
	signer ed25519.PrivateKey
}

func New(signer ed25519.PrivateKey) *Chain { return &Chain{signer: signer} }
func hashable(e domain.AuditEvent) []byte {
	e.CurrentHash = ""
	e.Signature = ""
	b, _ := json.Marshal(e)
	return b
}
func (c *Chain) Append(kind, actor, incident, epoch string, payload map[string]any) domain.AuditEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := "GENESIS"
	if len(c.events) > 0 {
		prev = c.events[len(c.events)-1].CurrentHash
	}
	e := domain.AuditEvent{Sequence: uint64(len(c.events) + 1), Timestamp: time.Now().UTC(), EventType: kind, Actor: actor, IncidentID: incident, EpochID: epoch, Payload: payload, PreviousHash: prev}
	e.CurrentHash = phoenixcrypto.Hash(hashable(e))
	e.Signature = phoenixcrypto.Sign(c.signer, []byte(e.CurrentHash))
	c.events = append(c.events, e)
	return e
}
func (c *Chain) Events() []domain.AuditEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]domain.AuditEvent(nil), c.events...)
}
func Verify(events []domain.AuditEvent, pub ed25519.PublicKey) error {
	prev := "GENESIS"
	for i, e := range events {
		if e.Sequence != uint64(i+1) || e.PreviousHash != prev {
			return errors.New("audit chain linkage failure")
		}
		h := phoenixcrypto.Hash(hashable(e))
		if h != e.CurrentHash || !phoenixcrypto.Verify(pub, []byte(h), e.Signature) {
			return errors.New("audit event integrity failure")
		}
		prev = h
	}
	return nil
}
