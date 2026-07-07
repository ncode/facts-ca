// Package ssldir is the agent-side certificate store, laid out exactly like a
// Puppet ssldir so facts-ca-cli's files are interchangeable with a Puppet
// agent's:
//
//	<dir>/private_keys/<certname>.pem
//	<dir>/public_keys/<certname>.pem
//	<dir>/certs/<certname>.pem
//	<dir>/certs/ca.pem
//	<dir>/certificate_requests/<certname>.pem
//	<dir>/crl.pem
package ssldir

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/ncode/facts-ca/internal/atomicfile"
)

type SSLDir struct {
	dir      string
	certname string
}

func New(dir, certname string) *SSLDir { return &SSLDir{dir: dir, certname: certname} }

// DiscoverCertname returns the single non-CA leaf cert basename in dir/certs,
// or "" if there are zero or several.
func DiscoverCertname(dir string) string {
	entries, err := os.ReadDir(filepath.Join(dir, "certs"))
	if err != nil {
		return ""
	}
	var found string
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || n == "ca.pem" || !strings.HasSuffix(n, ".pem") {
			continue
		}
		if found != "" {
			return ""
		}
		found = strings.TrimSuffix(n, ".pem")
	}
	return found
}

func (s *SSLDir) PrivateKeyPath() string {
	return filepath.Join(s.dir, "private_keys", s.certname+".pem")
}
func (s *SSLDir) PublicKeyPath() string {
	return filepath.Join(s.dir, "public_keys", s.certname+".pem")
}
func (s *SSLDir) CertPath() string   { return filepath.Join(s.dir, "certs", s.certname+".pem") }
func (s *SSLDir) CACertPath() string { return filepath.Join(s.dir, "certs", "ca.pem") }
func (s *SSLDir) CSRPath() string {
	return filepath.Join(s.dir, "certificate_requests", s.certname+".pem")
}
func (s *SSLDir) CRLPath() string { return filepath.Join(s.dir, "crl.pem") }

// Ensure creates the standard subdirectories (private_keys is locked to 0700).
func (s *SSLDir) Ensure() error {
	for _, sub := range []string{"public_keys", "certs", "certificate_requests"} {
		if err := os.MkdirAll(filepath.Join(s.dir, sub), 0o755); err != nil {
			return err
		}
	}
	return os.MkdirAll(filepath.Join(s.dir, "private_keys"), 0o700)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func (s *SSLDir) HasCert() bool { return exists(s.CertPath()) }
func (s *SSLDir) HasKey() bool  { return exists(s.PrivateKeyPath()) }

// LoadOrCreateKey returns the agent's private key, generating and persisting one
// (plus its public key) on first use. The private_keys dir is locked to 0700.
func (s *SSLDir) LoadOrCreateKey(bits int) (*rsa.PrivateKey, error) {
	b, err := os.ReadFile(s.PrivateKeyPath())
	if err == nil {
		return decodePrivateKey(b)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err // a real read error must not silently regenerate the key
	}
	if err := s.Ensure(); err != nil {
		return nil, err
	}
	key, err := generateKey(bits)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Dir(s.PrivateKeyPath()), 0o700)
	if err := atomicfile.WriteFile(s.PrivateKeyPath(), encodePrivateKey(key), 0o600); err != nil {
		return nil, err
	}
	pub, err := encodePublicKey(key)
	if err != nil {
		return nil, err
	}
	if err := atomicfile.WriteFile(s.PublicKeyPath(), pub, 0o644); err != nil {
		return nil, err
	}
	return key, nil
}

// WriteCSR / WriteCert / WriteCACert / WriteCRL persist PEM payloads durably.
func (s *SSLDir) WriteCSR(pem []byte) error  { return atomicfile.WriteFile(s.CSRPath(), pem, 0o644) }
func (s *SSLDir) WriteCert(pem []byte) error { return atomicfile.WriteFile(s.CertPath(), pem, 0o644) }
func (s *SSLDir) WriteCACert(pem []byte) error {
	return atomicfile.WriteFile(s.CACertPath(), pem, 0o644)
}
func (s *SSLDir) WriteCRL(pem []byte) error { return atomicfile.WriteFile(s.CRLPath(), pem, 0o644) }

func (s *SSLDir) ReadCACert() ([]byte, error) { return os.ReadFile(s.CACertPath()) }
func (s *SSLDir) ReadCert() ([]byte, error)   { return os.ReadFile(s.CertPath()) }
func (s *SSLDir) ReadPrivateKey() ([]byte, error) {
	return os.ReadFile(s.PrivateKeyPath())
}
func (s *SSLDir) ReadCRL() ([]byte, error) { return os.ReadFile(s.CRLPath()) }

const defaultKeyBits = 4096

func generateKey(bits int) (*rsa.PrivateKey, error) {
	if bits <= 0 {
		bits = defaultKeyBits
	}
	return rsa.GenerateKey(rand.Reader, bits)
}

func encodePrivateKey(key *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func encodePublicKey(key *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func decodePrivateKey(b []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM private key found")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return rk, nil
}
