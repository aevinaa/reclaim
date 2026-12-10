package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	libpeer "github.com/libp2p/go-libp2p/core/peer"
	phoenixcrypto "github.com/phoenixmesh/phoenixmesh/phoenix/crypto"
	"github.com/phoenixmesh/phoenixmesh/phoenix/membership"
	"os"
	"path/filepath"
)

func main() {
	out := flag.String("out", "", "create a new private key bundle directory (must not already exist)")
	demo := flag.Bool("demo", false, "print public deterministic demo fixtures")
	flag.Parse()
	if *out == "" && !*demo || *out != "" && *demo {
		fmt.Fprintln(os.Stderr, "choose -out NEW_DIRECTORY or -demo")
		os.Exit(2)
	}
	if *out != "" {
		if err := generate(*out); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("Key bundle created. Private seeds are stored in files and were not printed.")
		return
	}
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("peer-%d", i)
		seed := sha256.Sum256([]byte("PHOENIXMESH-DEMO-SEED:" + id))
		priv := ed25519.NewKeyFromSeed(seed[:])
		pub := priv.Public().(ed25519.PublicKey)
		fmt.Printf("%s seed=%s public=%s\n", id, base64.RawURLEncoding.EncodeToString(seed[:]), base64.RawURLEncoding.EncodeToString(pub))
	}
}

// This generates ordinary Ed25519 keys, not FROST shares or hardware-backed keys.
func generate(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("create new key directory: %w", err)
	}
	write := func(name string, data []byte) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		closeErr := f.Close()
		return errors.Join(err, closeErr)
	}
	manifest := membership.Manifest{Version: 1}
	meshIDs := map[string]string{}
	for _, id := range []string{"peer-1", "peer-2", "peer-3", "peer-4", "peer-5", "normal-iam", "audit-signer"} {
		pub, priv, err := phoenixcrypto.NewKey()
		if err != nil {
			return err
		}
		seed := []byte(base64.RawURLEncoding.EncodeToString(priv.Seed()) + "\n")
		err = write(id+".seed", seed)
		clear(seed)
		clear(priv)
		if err != nil {
			return err
		}
		if err := write(id+".pub", []byte(phoenixcrypto.EncodePublic(pub)+"\n")); err != nil {
			return err
		}
		if id == "normal-iam" || id == "audit-signer" {
			continue
		}
		manifest.Peers = append(manifest.Peers, membership.Entry{ID: id, Label: id, PublicKey: phoenixcrypto.EncodePublic(pub)})
		lpPub, err := libcrypto.UnmarshalEd25519PublicKey(pub)
		if err != nil {
			return err
		}
		pid, err := libpeer.IDFromPublicKey(lpPub)
		if err != nil {
			return err
		}
		meshIDs[id] = pid.String()
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := write("membership.json", data); err != nil {
		return err
	}
	data, err = json.MarshalIndent(meshIDs, "", "  ")
	if err != nil {
		return err
	}
	return write("mesh-peer-ids.json", data)
}
