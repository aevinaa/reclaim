package main

import (
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
	"path/filepath"
	"testing"
)

func TestGenerateFreshKeysWithoutOverwrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	if err := generate(dir); err != nil {
		t.Fatal(err)
	}
	_, keys, err := membership.Load(filepath.Join(dir, "membership.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, demoKeys := membership.Demo()
	for id, pub := range keys {
		priv, err := phoenixcrypto.ReadSeed(filepath.Join(dir, id+".seed"))
		if err != nil {
			t.Fatal(err)
		}
		if !pub.Equal(priv.Public()) || pub.Equal(demoKeys[id]) {
			t.Fatal("invalid or demo-generated key")
		}
	}
	if err := generate(dir); err == nil {
		t.Fatal("existing bundle was overwritten")
	}
}
