package ea

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// Bundle is the verified set of EA documents a component currently trusts.
type Bundle struct {
	EAPub     ed25519.PublicKey
	Manifest  Manifest
	Directory Directory
	Trust     TrustConfig
	Capsules  []Capsule
}

// Versions are the anti-rollback high-water marks persisted by each component.
type Versions struct {
	Manifest  int64 `json:"manifest"`
	Directory int64 `json:"directory"`
	Trust     int64 `json:"trust"`
	Capsules  int64 `json:"capsules"`
}

// LoadBundle reads and verifies every document in publicDir.
func LoadBundle(publicDir string) (*Bundle, error) {
	pub, err := sig.ReadPublic(filepath.Join(publicDir, FileEAPub))
	if err != nil {
		return nil, fmt.Errorf("ea: read EA public key: %w", err)
	}
	b := &Bundle{EAPub: pub}
	var env Envelope
	if err := ReadJSON(filepath.Join(publicDir, FileManifest), &env); err != nil {
		return nil, fmt.Errorf("ea: manifest: %w", err)
	}
	if err := Open(pub, env, "membership", &b.Manifest); err != nil {
		return nil, err
	}
	if err := b.Manifest.Validate(); err != nil {
		return nil, err
	}
	if err := ReadJSON(filepath.Join(publicDir, FileDirectory), &env); err != nil {
		return nil, fmt.Errorf("ea: operator directory: %w", err)
	}
	if err := Open(pub, env, "operators", &b.Directory); err != nil {
		return nil, err
	}
	if err := b.Directory.Validate(); err != nil {
		return nil, err
	}
	if err := ReadJSON(filepath.Join(publicDir, FileTrust), &env); err != nil {
		return nil, fmt.Errorf("ea: trust config: %w", err)
	}
	if err := Open(pub, env, "trust-config", &b.Trust); err != nil {
		return nil, err
	}
	var caps []Envelope
	if err := ReadJSON(filepath.Join(publicDir, FileCapsules), &caps); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("ea: capsules: %w", err)
	}
	for _, e := range caps {
		var c Capsule
		if err := Open(pub, e, "capsule-provenance", &c); err != nil {
			return nil, err
		}
		b.Capsules = append(b.Capsules, c)
	}
	return b, nil
}

func (b *Bundle) Versions() Versions {
	var cv int64
	for _, c := range b.Capsules {
		if c.Version > cv {
			cv = c.Version
		}
	}
	return Versions{Manifest: b.Manifest.Version, Directory: b.Directory.Version, Trust: b.Trust.Version, Capsules: cv}
}

// CheckRollback refuses any document older than the persisted high-water marks.
func (b *Bundle) CheckRollback(hw Versions) error {
	v := b.Versions()
	switch {
	case v.Manifest < hw.Manifest:
		return fmt.Errorf("ea: manifest v%d is older than stored v%d (rollback refused)", v.Manifest, hw.Manifest)
	case v.Directory < hw.Directory:
		return fmt.Errorf("ea: directory v%d is older than stored v%d (rollback refused)", v.Directory, hw.Directory)
	case v.Trust < hw.Trust:
		return fmt.Errorf("ea: trust config v%d is older than stored v%d (rollback refused)", v.Trust, hw.Trust)
	case v.Capsules < hw.Capsules:
		return fmt.Errorf("ea: capsule set v%d is older than stored v%d (rollback refused)", v.Capsules, hw.Capsules)
	}
	return nil
}

// CurrentCapsule returns the newest unrevoked, unexpired capsule for workload.
func (b *Bundle) CurrentCapsule(workload string, now time.Time) (Capsule, error) {
	var best *Capsule
	for i := range b.Capsules {
		c := b.Capsules[i]
		if c.Workload != workload || c.Valid(now) != nil {
			continue
		}
		if best == nil || c.Version > best.Version {
			best = &b.Capsules[i]
		}
	}
	if best == nil {
		return Capsule{}, fmt.Errorf("no valid EA-provenanced capsule for %s", workload)
	}
	return *best, nil
}

func (b *Bundle) Capsule(hash string) (Capsule, bool) {
	for _, c := range b.Capsules {
		if c.CapsuleHash == hash {
			return c, true
		}
	}
	return Capsule{}, false
}

// IAMKey returns the trusted normal-IAM key for kid.
func (b *Bundle) IAMKey(kid string) (ed25519.PublicKey, error) {
	for _, k := range b.Trust.NormalIAMKeys {
		if k.Kid == kid && !k.Retired {
			return sig.DecodePublic(k.PublicKey)
		}
	}
	return nil, fmt.Errorf("normal-IAM key %q is not trusted", kid)
}

// Watcher keeps a Bundle current, accepting only newer, valid documents.
type Watcher struct {
	dir      string
	mu       sync.RWMutex
	cur      *Bundle
	persist  func(Versions) error
	OnChange func(old, new *Bundle)
}

// NewWatcher loads the bundle, checks it against stored versions and persists the new marks.
func NewWatcher(dir string, stored Versions, persist func(Versions) error) (*Watcher, error) {
	b, err := LoadBundle(dir)
	if err != nil {
		return nil, err
	}
	if err := b.CheckRollback(stored); err != nil {
		return nil, err
	}
	if persist != nil {
		if err := persist(b.Versions()); err != nil {
			return nil, err
		}
	}
	return &Watcher{dir: dir, cur: b, persist: persist}, nil
}

func (w *Watcher) Get() *Bundle { w.mu.RLock(); defer w.mu.RUnlock(); return w.cur }

// Poll reloads the documents; a newer valid bundle replaces the current one.
func (w *Watcher) Poll() error {
	b, err := LoadBundle(w.dir)
	if err != nil {
		return err
	}
	w.mu.Lock()
	old := w.cur
	if err := b.CheckRollback(old.Versions()); err != nil {
		w.mu.Unlock()
		return err
	}
	if b.Versions() == old.Versions() {
		w.mu.Unlock()
		return nil
	}
	if w.persist != nil {
		if err := w.persist(b.Versions()); err != nil {
			w.mu.Unlock()
			return err
		}
	}
	w.cur = b
	w.mu.Unlock()
	if w.OnChange != nil {
		w.OnChange(old, b)
	}
	return nil
}

// Run polls every interval until stop is closed.
func (w *Watcher) Run(stop <-chan struct{}, interval time.Duration, onErr func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if err := w.Poll(); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}
