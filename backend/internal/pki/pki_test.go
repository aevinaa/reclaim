package pki

import (
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, dir string, ca *CA, id string) *Material {
	c, k, err := ca.Issue(id, []string{id}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	d := filepath.Join(dir, id)
	_ = os.MkdirAll(d, 0o700)
	_ = os.WriteFile(filepath.Join(d, "tls.crt"), c, 0o644)
	_ = os.WriteFile(filepath.Join(d, "tls.key"), k, 0o600)
	m, err := Load(d, filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestMutualTLSIdentity(t *testing.T) {
	dir := t.TempDir()
	ca, _ := NewCA("test")
	_ = os.WriteFile(filepath.Join(dir, "ca.crt"), ca.CertPEM(), 0o644)
	srv := write(t, dir, ca, "ledger-service")
	cli := write(t, dir, ca, "payment-api")
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srv.ServerConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- "accept error"
			return
		}
		tc := c.(*tls.Conn)
		if err := tc.Handshake(); err != nil {
			got <- "handshake error: " + err.Error()
			return
		}
		cs := tc.ConnectionState()
		id, _, err := PeerIdentity(&cs)
		if err != nil {
			got <- err.Error()
			return
		}
		got <- id
		c.Close()
	}()
	c, err := tls.Dial("tcp", ln.Addr().String(), cli.ClientConfig())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if id := <-got; id != "payment-api" {
		t.Fatalf("identity %q", id)
	}
	// A client without a certificate is refused.
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	nc, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err == nil {
		_, err = nc.Read(make([]byte, 1))
		nc.Close()
	}
	if err == nil {
		t.Fatal("anonymous TLS client accepted")
	}
	// A certificate from another CA is refused.
	other, _ := NewCA("other")
	odir := t.TempDir()
	_ = os.WriteFile(filepath.Join(odir, "ca.crt"), other.CertPEM(), 0o644)
	if _, err := Load(func() string { m := write(t, odir, other, "x"); _ = m; return filepath.Join(odir, "x") }(), filepath.Join(dir, "ca.crt")); err == nil {
		t.Fatal("foreign certificate loaded against our CA")
	}
}
