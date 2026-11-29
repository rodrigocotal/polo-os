package gate

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// CA is the certificate authority of one PoloOS install. The gatekeeper uses
// it to answer a world's TLS connections under the name the world asked for,
// so that it can read the request and decide on it.
//
// The private key is created on first start, written to a root-only file in
// polod's state directory, and used only inside polod. Worlds get the
// certificate. A world that trusts this certificate trusts nothing but the
// gatekeeper it already has to go through.
type CA struct {
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey

	// leafKey is the key of every certificate issued while polod runs. It
	// exists in memory only.
	leafKey *ecdsa.PrivateKey

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// LoadOrCreateCA reads the authority from dir (ca.key, ca.crt) or creates it.
func LoadOrCreateCA(dir string) (*CA, bool, error) {
	keyPath, certPath := filepath.Join(dir, "ca.key"), filepath.Join(dir, "ca.crt")
	ca := &CA{leaves: map[string]*tls.Certificate{}}
	var err error
	if ca.leafKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		return nil, false, err
	}

	keyPEM, keyErr := os.ReadFile(keyPath)
	certPEM, certErr := os.ReadFile(certPath)
	if keyErr == nil && certErr == nil {
		keyBlock, _ := pem.Decode(keyPEM)
		certBlock, _ := pem.Decode(certPEM)
		if keyBlock == nil || certBlock == nil {
			return nil, false, errors.New("gate CA: the key or certificate file is not PEM")
		}
		parsed, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, false, fmt.Errorf("gate CA key: %w", err)
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, false, errors.New("gate CA key: not an ECDSA key")
		}
		cert, err := x509.ParseCertificate(certBlock.Bytes)
		if err != nil {
			return nil, false, fmt.Errorf("gate CA certificate: %w", err)
		}
		if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
			return nil, false, errors.New("gate CA: the certificate does not belong to the key")
		}
		ca.key, ca.cert, ca.certPEM = key, cert, pem.EncodeToMemory(certBlock)
		return ca, false, nil
	}
	if !errors.Is(keyErr, os.ErrNotExist) && keyErr != nil {
		return nil, false, keyErr
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, false, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "PoloOS gatekeeper (this install only)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, false, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, err
	}
	if err := writePrivate(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, false, err
	}
	ca.certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writePrivate(certPath, ca.certPEM, 0o644); err != nil {
		return nil, false, err
	}
	if ca.cert, err = x509.ParseCertificate(der); err != nil {
		return nil, false, err
	}
	ca.key = key
	return ca, true, nil
}

func writePrivate(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// CertPEM returns the authority's certificate. It is the only part of the
// authority a world ever sees.
func (ca *CA) CertPEM() []byte { return append([]byte(nil), ca.certPEM...) }

// leafLifetime is how long an issued certificate is valid.
const leafLifetime = 7 * 24 * time.Hour

// Leaf returns a certificate for host, which is a DNS name or a literal
// address, signed by the authority.
func (ca *CA) Leaf(host string) (*tls.Certificate, error) {
	if host == "" || len(host) > 253 {
		return nil, fmt.Errorf("cannot issue a certificate for %q", host)
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if leaf, ok := ca.leaves[host]; ok && time.Until(leaf.Leaf.NotAfter) > 24*time.Hour {
		return leaf, nil
	}
	if len(ca.leaves) > 4096 {
		// A world can ask for any name; do not let the cache grow without bound.
		ca.leaves = map[string]*tls.Certificate{}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &ca.leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ca.leafKey, Leaf: parsed}
	ca.leaves[host] = leaf
	return leaf, nil
}
