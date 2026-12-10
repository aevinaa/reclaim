package quorum

import (
	"crypto/ed25519"
	"errors"
	"sort"
	"sync"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
)

type Vote struct {
	PeerID            string `json:"peer_id"`
	AuthorizationHash string `json:"authorization_hash"`
	Signature         string `json:"signature"`
}
type Collector struct {
	mu        sync.Mutex
	threshold int
	members   map[string]ed25519.PublicKey
	votes     map[string]Vote
}

func New(threshold int, members map[string]ed25519.PublicKey) *Collector {
	return &Collector{threshold: threshold, members: members, votes: map[string]Vote{}}
}
func (c *Collector) Add(v Vote, expected string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	pub, ok := c.members[v.PeerID]
	if !ok {
		return errors.New("unauthorized voter")
	}
	if v.AuthorizationHash != expected {
		return errors.New("vote for wrong authorization")
	}
	if _, ok = c.votes[v.PeerID]; ok {
		return errors.New("duplicate vote")
	}
	if !phoenixcrypto.VerifyDomain(pub, phoenixcrypto.DomainEpochVote, expected, v.Signature) {
		return errors.New("invalid vote signature")
	}
	c.votes[v.PeerID] = v
	return nil
}
func (c *Collector) Count() int       { c.mu.Lock(); defer c.mu.Unlock(); return len(c.votes) }
func (c *Collector) Authorized() bool { return c.Count() >= c.threshold }
func (c *Collector) Signatures() map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]string{}
	for id, v := range c.votes {
		out[id] = v.Signature
	}
	return out
}
func (c *Collector) Voters() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	ids := make([]string, 0, len(c.votes))
	for id := range c.votes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
