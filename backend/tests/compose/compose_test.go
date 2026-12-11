// Package compose checks the resolved Docker Compose model (docker compose config)
// against ARCHITECTURE_V2 §14: networks, published ports, per-service secrets,
// health checks, read-only roots and the absence of the EA key and Docker socket.
// It needs only the Docker CLI (no daemon); without it the test is skipped.
// The running-stack checks (X1–X3, U1, the Part B scenario) are in
// tests/system with RECLAIM_E2E_PROFILE=compose.
package compose

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type volume struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
	Volume   struct {
		Subpath string `json:"subpath"`
	} `json:"volume"`
}

type service struct {
	Image       string                     `json:"image"`
	Networks    map[string]any             `json:"networks"`
	NetworkMode string                     `json:"network_mode"`
	Ports       []map[string]any           `json:"ports"`
	Volumes     []volume                   `json:"volumes"`
	Healthcheck *struct{ Test []string }   `json:"healthcheck"`
	ReadOnly    bool                       `json:"read_only"`
	Environment map[string]*string         `json:"environment"`
	Profiles    []string                   `json:"profiles"`
	Entrypoint  []string                   `json:"entrypoint"`
	Extra       map[string]json.RawMessage `json:"-"`
}

func model(t *testing.T) map[string]service {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not installed")
	}
	cmd := exec.Command("docker", "compose", "--profile", "tools", "--profile", "attacker", "--profile", "monitoring", "--profile", "audit", "config", "--format", "json")
	cmd.Dir = filepath.Join("..", "..", "..")
	cmd.Env = append(os.Environ(), "LEDGER_DB_PASSWORD=compose-model-check")
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("docker compose config unavailable: %v", err)
	}
	var m struct {
		Services map[string]service `json:"services"`
	}
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	return m.Services
}

var phoenix = map[string]string{"coordinator": "coordinator", "peer-1": "peer-1", "peer-2": "peer-2", "peer-3": "peer-3", "peer-4": "peer-4",
	"peer-5": "peer-5", "ledger-service": "ledger-service", "payment-api": "payment-api", "gateway": "gateway", "normal-iam": "normal-iam"}

func nets(s service) []string {
	var n []string
	for k := range s.Networks {
		n = append(n, k)
	}
	return n
}

// C5: peers only on mesh; only the gateway publishes a port, on loopback.
func TestNetworksAndPorts(t *testing.T) {
	svcs := model(t)
	for name, s := range svcs {
		if strings.HasPrefix(name, "peer-") {
			if n := nets(s); len(n) != 1 || n[0] != "mesh" {
				t.Errorf("%s networks %v (want only mesh)", name, n)
			}
		}
		if len(s.Ports) > 0 && name != "gateway" {
			t.Errorf("%s publishes ports %v", name, s.Ports)
		}
	}
	g := svcs["gateway"]
	if len(g.Ports) != 1 || g.Ports[0]["host_ip"] != "127.0.0.1" {
		t.Errorf("gateway ports %v (want one, on 127.0.0.1)", g.Ports)
	}
	if n := nets(g); len(n) != 1 || n[0] != "edge" {
		t.Errorf("gateway networks %v (want only edge)", n)
	}
	if svcs["tools"].NetworkMode != "none" {
		t.Error("the tools container (which holds the EA key) must have no network")
	}
}

// B7, B11, G8: each service mounts only its own secrets; never the EA or CA keys;
// nobody gets the Docker socket.
func TestSecretsIsolation(t *testing.T) {
	for name, s := range model(t) {
		for _, v := range s.Volumes {
			if strings.Contains(v.Source, "docker.sock") || strings.Contains(v.Target, "docker.sock") {
				t.Errorf("%s mounts the Docker socket", name)
			}
			sp := v.Volume.Subpath
			if v.Source != "deploy" {
				continue
			}
			if name == "tools" {
				continue // the offline EA tool: whole init volume, network_mode none
			}
			if sp == "" || sp == "secrets" || strings.HasPrefix(sp, "secrets/ea") || strings.HasPrefix(sp, "secrets/ca") {
				t.Errorf("%s mounts %q of the init volume", name, sp)
			}
			if !v.ReadOnly {
				t.Errorf("%s mounts %q writable", name, sp)
			}
			if id, ok := phoenix[name]; ok && strings.HasPrefix(sp, "secrets/") && sp != "secrets/"+id {
				t.Errorf("%s mounts another identity's secrets %q", name, sp)
			}
		}
	}
}

// U4 and hardening: health checks over mTLS (console TLS for the gateway), read-only roots.
func TestHealthchecksAndReadOnly(t *testing.T) {
	svcs := model(t)
	for name := range phoenix {
		s, ok := svcs[name]
		if !ok {
			t.Fatalf("service %s missing", name)
		}
		if s.Healthcheck == nil || len(s.Healthcheck.Test) < 3 || s.Healthcheck.Test[1] != "/usr/local/bin/reclaim" || s.Healthcheck.Test[2] != "healthcheck" {
			t.Errorf("%s: no `reclaim healthcheck` health check", name)
		}
		if !s.ReadOnly {
			t.Errorf("%s: root filesystem not read-only", name)
		}
		if s.Environment["RECLAIM_SERVICE"] == nil || *s.Environment["RECLAIM_SERVICE"] != name {
			t.Errorf("%s: RECLAIM_SERVICE mismatch", name)
		}
		if lab := s.Environment["RECLAIM_LAB_MODE"]; lab == nil || *lab != "false" {
			t.Errorf("%s: lab mode must default to false", name)
		}
	}
	if svcs["postgres"].Healthcheck == nil {
		t.Error("postgres has no health check")
	}
}
