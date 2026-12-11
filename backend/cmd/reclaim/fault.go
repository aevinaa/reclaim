package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/ea"
	"github.com/phoenixmesh/phoenixmesh/internal/httpx"
	"github.com/phoenixmesh/phoenixmesh/internal/pki"
	"github.com/phoenixmesh/phoenixmesh/internal/sig"
	"github.com/phoenixmesh/phoenixmesh/internal/token"
)

// Docker names (see docker-compose.yml: container_name reclaim-<svc>, network reclaim-mesh).
func container(id string) string { return "reclaim-" + id }

const (
	dockerMesh     = "reclaim-mesh"
	dockerMinority = "reclaim-partition"
)

func docker(args ...string) error {
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

func relayCut(l layout, ports []int, cut bool) error {
	tok, err := os.ReadFile(filepath.Join(l.run(), "relay.token"))
	if err != nil {
		return errRelayDown
	}
	b, _ := json.Marshal(map[string]any{"ports": ports, "cut": cut})
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/cut", PortRelayCtl), bytes.NewReader(b))
	req.Header.Set("X-Relay-Token", strings.TrimSpace(string(tok)))
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		return errRelayDown
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		return fmt.Errorf("relay refused: %s", resp.Status)
	}
	return nil
}

func cmdFault(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: reclaim fault kill|start|restart <svc> | partition <peer,peer> | heal | steal-iam-key | byzantine <peer> [--docker]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("fault "+sub, flag.ExitOnError)
	useDocker := fs.Bool("docker", false, "act on the Docker Compose deployment instead of the local profile")
	var pos []string
	c := localFlagsPos(fs, args[1:], &pos)
	target := ""
	if len(pos) > 0 {
		target = pos[0]
	}
	switch sub {
	case "kill", "start", "restart":
		if target == "" {
			return fmt.Errorf("usage: reclaim fault %s <service>", sub)
		}
		if *useDocker {
			if sub == "start" {
				return docker("start", container(target))
			}
			if sub == "restart" {
				return docker("restart", container(target))
			}
			return docker("kill", container(target))
		}
		if sub != "start" {
			if err := c.kill(target); err != nil && sub == "kill" {
				return err
			}
			fmt.Println("killed", target, "(SIGKILL / TerminateProcess)")
		}
		if sub != "kill" {
			if err := c.startService(target); err != nil {
				return err
			}
			fmt.Println("started", target, "pid", c.pid(target))
		}
		return nil
	case "partition", "heal":
		minority := map[string]bool{}
		for _, p := range strings.Split(target, ",") {
			if p = strings.TrimSpace(p); p != "" {
				minority[p] = true
			}
		}
		if *useDocker {
			if sub == "heal" {
				for _, p := range peerIDs {
					_ = docker("network", "disconnect", dockerMinority, container(p))
					_ = docker("network", "connect", dockerMesh, container(p))
				}
				_ = docker("network", "rm", dockerMinority)
				return nil
			}
			_ = docker("network", "create", dockerMinority)
			for p := range minority {
				if err := docker("network", "connect", dockerMinority, container(p)); err != nil {
					return err
				}
				if err := docker("network", "disconnect", dockerMesh, container(p)); err != nil {
					return err
				}
			}
			fmt.Println("partitioned", target, "from the coordinator, the ledger and the other peers (they still reach each other)")
			return nil
		}
		if sub == "heal" {
			var all []int
			for _, r := range Routes() {
				all = append(all, r.Listen)
			}
			if err := relayCut(c.l, all, false); err != nil {
				return err
			}
			fmt.Println("healed: all relay links open")
			return nil
		}
		if len(minority) == 0 {
			return errors.New("usage: reclaim fault partition peer-4,peer-5")
		}
		cuts := PartitionCuts(minority)
		if err := relayCut(c.l, cuts, true); err != nil {
			return err
		}
		fmt.Printf("partitioned %s: %d relay links cut (existing TCP connections closed, new ones refused)\n", target, len(cuts))
		return nil
	case "steal-iam-key":
		if *useDocker {
			return docker("compose", "--profile", "attacker", "run", "--rm", "attacker")
		}
		key, err := os.ReadFile(filepath.Join(c.l.secrets("normal-iam"), "signer.key"))
		if err != nil {
			return err
		}
		return mintAndPay(bytes.NewReader(key), url(PortLedger), c.l.secrets("payment-api"), filepath.Join(c.l.public(), ea.FileServiceCA))
	case "mint-and-pay": // internal: runs where the stolen key is presented (also inside the container)
		fs2 := flag.NewFlagSet("mint-and-pay", flag.ExitOnError)
		keyPath := fs2.String("key", "", "stolen normal-IAM key file (default: stdin)")
		ledger := fs2.String("ledger", "", "ledger URL")
		certDir := fs2.String("cert-dir", "", "TLS identity used to reach the ledger")
		ca := fs2.String("ca", "", "service CA certificate")
		_ = parseInterspersed(fs2, args[1:])
		in := io.Reader(os.Stdin)
		if *keyPath != "" {
			f, err := os.Open(*keyPath)
			if err != nil {
				return err
			}
			defer f.Close()
			in = f
		}
		return mintAndPay(in, *ledger, *certDir, *ca)
	case "byzantine":
		if *useDocker {
			return errors.New("in Docker use the Lab page scenario 'byzantine-equivocation' (lab mode), which drives the same peer flag")
		}
		if target == "" {
			return errors.New("usage: reclaim fault byzantine peer-2")
		}
		m, err := pki.Load(c.l.secrets("coordinator"), filepath.Join(c.l.public(), ea.FileServiceCA))
		if err != nil {
			return err
		}
		err = httpx.Do(context.Background(), httpx.Client(m, 3*time.Second), http.MethodPost, url(PortPeerHTTP+nodeIndex(target))+"/v2/lab/byzantine", map[string]string{}, nil, nil)
		if err != nil {
			return fmt.Errorf("%v (the profile must run with --lab)", err)
		}
		fmt.Println(target, "now skips voting rules 1 and 2 (lab). Run the Lab scenario 'byzantine-equivocation' to send it a conflicting authorization.")
		return nil
	}
	return fmt.Errorf("unknown fault %q", sub)
}

// mintAndPay is the attacker tool: it mints a normal-IAM token with a stolen key and
// presents it to the ledger from payment-api's network identity (§15 "IAM key theft").
func mintAndPay(keyIn io.Reader, ledger, certDir, ca string) error {
	line, err := bufio.NewReader(keyIn).ReadString('\n')
	if err != nil && err != io.EOF {
		return err
	}
	priv, err := sig.DecodeSeed(strings.TrimSpace(line))
	if err != nil {
		return err
	}
	m, err := pki.Load(certDir, ca)
	if err != nil {
		return err
	}
	now := time.Now()
	jti := make([]byte, 8)
	_, _ = rand.Read(jti)
	// Backdated issue time: an attacker with the key can choose any iat.
	tok, err := token.Sign(priv, iamKid, token.Claims{Issuer: "normal-iam", Subject: "payment-api", Audience: "ledger-service", ID: "attacker-" + hex.EncodeToString(jti),
		IssuedAt: now.Add(-time.Hour).Unix(), NotBefore: now.Add(-time.Hour).Unix(), Expires: now.Add(5 * time.Minute).Unix(), Kid: iamKid, Permissions: []string{"ledger:write"}})
	if err != nil {
		return err
	}
	h := sha256.Sum256([]byte(tok))
	var out map[string]any
	err = httpx.Do(context.Background(), httpx.Client(m, 5*time.Second), http.MethodPost, ledger+"/v2/transactions",
		map[string]any{"action": "ledger:write", "resource": "ledger", "amount_cents": 99999, "memo": "ATTACKER: token minted with stolen normal-IAM key"}, &out,
		map[string]string{"Authorization": "Bearer " + tok, "Idempotency-Key": "attack-" + hex.EncodeToString(h[:8])})
	if err != nil {
		fmt.Println("LEDGER REJECTED the forged-but-validly-signed token:", err)
		return nil
	}
	fmt.Printf("LEDGER ACCEPTED the attacker's token (txn_seq %v). Declare ISSUER_COMPROMISE to stop this.\n", out["txn_seq"])
	return nil
}
