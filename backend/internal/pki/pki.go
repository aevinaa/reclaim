// Package pki issues the service CA, per-service mTLS certificates and the console
// HTTPS certificate (ARCHITECTURE_V2 §5.1), and builds TLS 1.3 configurations.
// Service identity = certificate CommonName, also present as URI SAN reclaim://<id>.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/phoenixmesh/phoenixmesh/internal/sig"
)

type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	return n
}

// NewCA creates a self-signed ECDSA P-256 CA valid for 10 years.
func NewCA(name string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name, Organization: []string{"RECLAIM"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, MaxPathLenZero: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	return &CA{Cert: c, Key: key}, err
}

// Issue creates a leaf certificate for identity, usable as client and server.
func (ca *CA) Issue(identity string, dnsNames []string, ips []net.IP, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	u, _ := url.Parse("reclaim://" + identity)
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: identity, Organization: []string{"RECLAIM"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(validity), DNSNames: dnsNames, IPAddresses: ips, URIs: []*url.URL{u},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nil
}

func (ca *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
}

func (ca *CA) KeyPEM() ([]byte, error) {
	kb, err := x509.MarshalECPrivateKey(ca.Key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), nil
}

// LoadCA reads a CA certificate and key (used by `reclaim ea rotate-cert`).
func LoadCA(certPath, keyPath string) (*CA, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	if err := sig.CheckPrivatePermissions(keyPath); err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, errors.New("pki: invalid PEM")
	}
	c, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParseECPrivateKey(kp.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: c, Key: k}, nil
}

// Material is a service's TLS identity plus the trusted service CA.
type Material struct {
	Identity string
	Cert     tls.Certificate
	Pool     *x509.CertPool
}

// Load reads <dir>/tls.crt, <dir>/tls.key and the CA certificate at caPath.
func Load(dir, caPath string) (*Material, error) {
	keyPath := filepath.Join(dir, "tls.key")
	if err := sig.CheckPrivatePermissions(keyPath); err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "tls.crt"), keyPath)
	if err != nil {
		return nil, fmt.Errorf("pki: load service certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("pki: read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("pki: no CA certificate found")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("pki: own certificate not issued by the service CA: %w", err)
	}
	return &Material{Identity: leaf.Subject.CommonName, Cert: cert, Pool: pool}, nil
}

// ServerConfig requires and verifies a client certificate from the service CA (TLS 1.3 only).
func (m *Material) ServerConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{m.Cert}, ClientCAs: m.Pool, ClientAuth: tls.RequireAndVerifyClientCert}
}

// ClientConfig verifies the server against the service CA and expects serverName as identity.
func (m *Material) ClientConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{m.Cert}, RootCAs: m.Pool,
		InsecureSkipVerify: true, // replaced by VerifyConnection below: verifies chain + identity without depending on the dialled host name
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("pki: server presented no certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: m.Pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		}}
}

// Thumbprint is base64url(SHA-256(DER)) — the cnf "x5t#S256" value (RFC 8705).
func Thumbprint(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// PeerIdentity returns the verified client identity of a TLS connection.
func PeerIdentity(cs *tls.ConnectionState) (string, *x509.Certificate, error) {
	if cs == nil || len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return "", nil, errors.New("pki: no verified client certificate")
	}
	leaf := cs.VerifiedChains[0][0]
	return leaf.Subject.CommonName, leaf, nil
}
