package sig

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WritePrivate writes a private key seed to path with owner-only permissions.
// It refuses to overwrite an existing file.
func WritePrivate(path string, priv ed25519.PrivateKey) error {
	return WriteSecretFile(path, []byte(EncodeSeed(priv)+"\n"))
}

// WriteSecretFile creates path exclusively with 0600 (owner-only ACL on Windows).
func WriteSecretFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		return err
	}
	return restrictToOwner(path)
}

// ReadPrivate loads a private key seed, refusing files readable by others.
func ReadPrivate(path string) (ed25519.PrivateKey, error) {
	if err := CheckPrivatePermissions(path); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", filepath.Base(path), err)
	}
	k, err := DecodeSeed(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("key %s: %w", filepath.Base(path), err)
	}
	return k, nil
}

// ReadPublic loads a base64url public key file.
func ReadPublic(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return DecodePublic(strings.TrimSpace(string(b)))
}
