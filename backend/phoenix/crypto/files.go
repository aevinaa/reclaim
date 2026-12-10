package crypto

import (
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"strings"
)

// ReadSeed supports secret-manager mounted files; values never appear in errors.
func ReadSeed(path string) (ed25519.PrivateKey, error) {
	b, err := readSmallFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return PrivateFromSeed(strings.TrimSpace(string(b)))
}

func ReadPublic(path string) (ed25519.PublicKey, error) {
	b, err := readSmallFile(path)
	if err != nil {
		return nil, err
	}
	return DecodePublic(strings.TrimSpace(string(b)))
}

func readSmallFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) == 0 {
		return nil, errors.New("cannot read key file")
	}
	if len(b) > 4096 {
		clear(b)
		return nil, errors.New("key file is too large")
	}
	return b, nil
}
