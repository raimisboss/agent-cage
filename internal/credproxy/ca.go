package credproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// EphemeralCA holds an in-memory per-session ECDSA P-256 certificate authority.
// The private key is never written to disk.
type EphemeralCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// NewEphemeralCA generates a fresh short-lived ECDSA P-256 root CA in memory.
func NewEphemeralCA() (*EphemeralCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "agent-cage ephemeral session CA",
			Organization: []string{"agent-cage local proxy"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA cert: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &EphemeralCA{
		cert:    parsed,
		key:     key,
		certPEM: certPEM,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

// CertPEM returns the PEM-encoded public CA certificate (never the private key).
func (ca *EphemeralCA) CertPEM() []byte {
	out := make([]byte, len(ca.certPEM))
	copy(out, ca.certPEM)
	return out
}

// WriteCertFiles writes ONLY the public CA certificate (cage-ca.pem) and a combined
// system-roots + ephemeral CA bundle (ca-bundle.pem) into dir with 0600 permissions.
func (ca *EphemeralCA) WriteCertFiles(dir string) (caPath, bundlePath string, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create CA cert dir: %w", err)
	}
	caPath = filepath.Join(dir, "cage-ca.pem")
	if err := os.WriteFile(caPath, ca.certPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write cage-ca.pem: %w", err)
	}

	var bundle []byte
	for _, sysPath := range systemCAPaths() {
		if data, rErr := os.ReadFile(sysPath); rErr == nil && len(data) > 0 {
			bundle = append(bundle, data...)
			if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
				bundle = append(bundle, '\n')
			}
			break
		}
	}
	bundle = append(bundle, ca.certPEM...)

	bundlePath = filepath.Join(dir, "ca-bundle.pem")
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		return "", "", fmt.Errorf("write ca-bundle.pem: %w", err)
	}
	return caPath, bundlePath, nil
}

// CertForHost returns a cached or freshly signed TLS leaf certificate for host.
func (ca *EphemeralCA) CertForHost(host string) (*tls.Certificate, error) {
	norm := normalizeHost(host)
	ca.mu.RLock()
	if cached, ok := ca.cache[norm]; ok {
		ca.mu.RUnlock()
		return cached, nil
	}
	ca.mu.RUnlock()

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: norm,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(norm); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{norm}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %q: %w", norm, err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  leafKey,
	}

	ca.mu.Lock()
	ca.cache[norm] = tlsCert
	ca.mu.Unlock()
	return tlsCert, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	return n, nil
}

func systemCAPaths() []string {
	var paths []string
	if env := os.Getenv("SSL_CERT_FILE"); env != "" {
		paths = append(paths, env)
	}
	paths = append(paths,
		"/etc/ssl/cert.pem",                  // macOS, Alpine, FreeBSD
		"/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu
		"/etc/pki/tls/certs/ca-bundle.crt",   // Fedora, RHEL
		"/etc/ssl/ca-bundle.pem",             // openSUSE
	)
	return paths
}
