package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Services of the local profile, in start order.
var localServices = []string{"normal-iam", "peer-1", "peer-2", "peer-3", "peer-4", "peer-5", "ledger-service", "coordinator", "payment-api", "gateway"}

type localCfg struct {
	l       layout
	bin     string
	policy  string
	console string
	lab     bool
}

func exeName(n string) string {
	if runtime.GOOS == "windows" {
		return n + ".exe"
	}
	return n
}

func localFlags(fs *flag.FlagSet, args []string) *localCfg { return localFlagsPos(fs, args, nil) }

// localFlagsPos is localFlags that also returns positional arguments, wherever
// they appear among the flags.
func localFlagsPos(fs *flag.FlagSet, args []string, pos *[]string) *localCfg {
	dir := fs.String("dir", "deploy", "deployment directory created by 'reclaim init'")
	self, _ := os.Executable()
	bin := fs.String("bin", filepath.Join(filepath.Dir(self), exeName("phoenix")), "path of the phoenix service binary")
	pol := fs.String("policy", filepath.Join("backend", "policy"), "Rego policy directory")
	con := fs.String("console", filepath.Join("frontend", "dist"), "built console directory")
	lab := fs.Bool("lab", false, "enable lab mode (labelled simulations)")
	p := parseInterspersed(fs, args)
	if pos != nil {
		*pos = p
	}
	abs := func(p string) string { a, _ := filepath.Abs(p); return a }
	return &localCfg{l: layout{abs(*dir)}, bin: abs(*bin), policy: abs(*pol), console: abs(*con), lab: *lab}
}

func modeOf(id string) string {
	switch {
	case strings.HasPrefix(id, "peer-"):
		return "peer"
	case id == "ledger-service":
		return "ledger"
	case id == "payment-api":
		return "payment"
	}
	return id
}

func listenOf(id string) int {
	switch id {
	case "gateway":
		return PortGateway
	case "coordinator":
		return PortCoordinator
	case "ledger-service":
		return PortLedger
	case "payment-api":
		return PortPayment
	case "normal-iam":
		return PortNormalIAM
	}
	return PortPeerHTTP + nodeIndex(id)
}

func (c *localCfg) env(id string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "RECLAIM_") && !strings.HasPrefix(kv, "PHOENIX_") && !strings.HasPrefix(kv, "MESH_") {
			env = append(env, kv)
		}
	}
	lab := "false"
	if c.lab {
		lab = "true"
	}
	env = append(env, "PHOENIX_MODE="+modeOf(id), "RECLAIM_SERVICE="+id, "RECLAIM_SECRETS="+c.l.secrets(id), "RECLAIM_PUBLIC="+c.l.public(),
		"RECLAIM_POLICY="+c.policy, "RECLAIM_STATE="+c.l.state(id), fmt.Sprintf("RECLAIM_LISTEN=127.0.0.1:%d", listenOf(id)),
		"RECLAIM_ADDRS="+AddrsFor(id), "RECLAIM_LAB_MODE="+lab)
	switch {
	case strings.HasPrefix(id, "peer-"):
		n := nodeIndex(id)
		env = append(env, fmt.Sprintf("MESH_LISTEN=/ip4/127.0.0.1/tcp/%d", PortPeerP2P+n), "MESH_BOOTSTRAP="+MeshBootstrap(n), "MESH_ADVERTISE_NONE=true")
	case id == "normal-iam":
		env = append(env, "NORMAL_IAM_KID="+iamKid)
	case id == "payment-api":
		env = append(env, "RECLAIM_WORKLOAD_CONFIG="+filepath.Join(c.l.public(), "payment-config.json"))
	case id == "gateway":
		env = append(env, "RECLAIM_CONSOLE="+c.console, fmt.Sprintf("GATEWAY_ORIGIN=https://127.0.0.1:%d,https://localhost:%d", PortGateway, PortGateway))
	}
	return env
}

func (c *localCfg) pidFile(id string) string { return filepath.Join(c.l.run(), id+".pid") }

func (c *localCfg) spawn(id string, args []string, env []string) error {
	if err := os.MkdirAll(c.l.logs(), 0o700); err != nil {
		return err
	}
	logf, err := os.OpenFile(filepath.Join(c.l.logs(), id+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	bin := c.bin
	if id == "relay" {
		bin, _ = os.Executable()
	}
	cmd := exec.Command(bin, args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, logf, logf
	detach(cmd)
	if err := cmd.Start(); err != nil {
		logf.Close()
		return fmt.Errorf("start %s: %w", id, err)
	}
	logf.Close()
	return os.WriteFile(c.pidFile(id), []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
}

func (c *localCfg) startService(id string) error {
	if alive(c.pid(id)) {
		return fmt.Errorf("%s is already running", id)
	}
	return c.spawn(id, nil, c.env(id))
}

func (c *localCfg) pid(id string) int {
	b, err := os.ReadFile(c.pidFile(id))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func (c *localCfg) kill(id string) error {
	p := c.pid(id)
	if p == 0 || !alive(p) {
		return fmt.Errorf("%s is not running", id)
	}
	proc, err := os.FindProcess(p)
	if err != nil {
		return err
	}
	if err := proc.Kill(); err != nil { // SIGKILL on Unix, TerminateProcess on Windows
		return err
	}
	_ = os.Remove(c.pidFile(id))
	return nil
}

func listening(port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func cmdLocal(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: reclaim local up [--lab] | down | status")
	}
	fs := flag.NewFlagSet("local "+args[0], flag.ExitOnError)
	c := localFlags(fs, args[1:])
	switch args[0] {
	case "up":
		if _, err := os.Stat(c.bin); err != nil {
			return fmt.Errorf("phoenix binary not found at %s (build it: go build -o bin/ ./cmd/...)", c.bin)
		}
		if _, err := os.Stat(c.l.public()); err != nil {
			return fmt.Errorf("%s not initialised: run 'reclaim init --dir %s' first", c.l.dir, c.l.dir)
		}
		if _, err := os.Stat(filepath.Join(c.console, "index.html")); err != nil {
			fmt.Fprintf(os.Stderr, "note: console not built at %s; the gateway will answer 404 for the UI until you run 'npm run build' in frontend/\n", c.console)
		}
		tok := make([]byte, 24)
		_, _ = rand.Read(tok)
		if err := os.WriteFile(filepath.Join(c.l.run(), "relay.token"), []byte(hex.EncodeToString(tok)), 0o600); err != nil {
			return err
		}
		if !alive(c.pid("relay")) {
			if err := c.spawn("relay", []string{"relay", "--dir", c.l.dir}, os.Environ()); err != nil {
				return err
			}
		}
		time.Sleep(500 * time.Millisecond)
		for _, id := range localServices {
			if alive(c.pid(id)) {
				fmt.Printf("  %-15s already running (pid %d)\n", id, c.pid(id))
				continue
			}
			if err := c.startService(id); err != nil {
				return err
			}
			fmt.Printf("  %-15s started (pid %d), log %s\n", id, c.pid(id), filepath.Join(c.l.logs(), id+".log"))
			time.Sleep(300 * time.Millisecond)
		}
		fmt.Printf("\nConsole: https://127.0.0.1:%d  (trust %s once, or accept the browser warning)\n", PortGateway, filepath.Join(c.l.public(), "console-ca.crt"))
		if c.lab {
			fmt.Println("LAB MODE is ON: simulations are available and labelled.")
		}
		fmt.Println("Check health with: reclaim local status")
		return nil
	case "down":
		for i := len(localServices) - 1; i >= 0; i-- {
			if err := c.kill(localServices[i]); err == nil {
				fmt.Println("  stopped", localServices[i])
			}
		}
		if err := c.kill("relay"); err == nil {
			fmt.Println("  stopped relay")
		}
		return nil
	case "status":
		for _, id := range append([]string{"relay"}, localServices...) {
			p := c.pid(id)
			state := "STOPPED"
			if alive(p) {
				state = "RUNNING"
			}
			port := PortRelayCtl
			if id != "relay" {
				port = listenOf(id)
			}
			lis := "not listening"
			if listening(port) {
				lis = "listening"
			}
			fmt.Printf("  %-15s %-8s pid %-7d port %-5d %s\n", id, state, p, port, lis)
		}
		return nil
	}
	return fmt.Errorf("unknown local command %q", args[0])
}
