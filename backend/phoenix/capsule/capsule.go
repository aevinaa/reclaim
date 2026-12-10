package capsule

import (
	"encoding/json"
	"errors"
	"sort"

	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/domain"
)

// CanonicalBytes serializes only signed capsule content. Lists are sorted and
// witness/status/hash fields are excluded so every witness hashes identical bytes.
func CanonicalBytes(c domain.TrustCapsule) ([]byte, error) {
	if c.CapsuleID == "" || c.WorkloadID == "" || c.ImageDigest == "" {
		return nil, errors.New("capsule identity and image digest are required")
	}
	c.Dependencies = append([]string(nil), c.Dependencies...)
	c.AllowedResources = append([]string(nil), c.AllowedResources...)
	c.AllowedActions = append([]string(nil), c.AllowedActions...)
	sort.Strings(c.Dependencies)
	sort.Strings(c.AllowedResources)
	sort.Strings(c.AllowedActions)
	c.Witnesses = nil
	c.Status = ""
	c.Hash = ""
	return json.Marshal(c)
}

func Hash(c domain.TrustCapsule) (string, error) {
	b, err := CanonicalBytes(c)
	if err != nil {
		return "", err
	}
	return phoenixcrypto.Hash(b), nil
}
