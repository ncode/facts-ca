package agent

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/ncode/facts-ca/pki"
)

// Identity is a CA-signed mTLS identity: the issued leaf certificate, its key,
// and the pinned CA. It yields ready-to-use client and server TLS, so a consumer
// gets inbound + outbound mutual TLS with no Puppet-protocol knowledge.
//
// The TLS configs read the current certificate through Get(Client)Certificate
// callbacks, so a future renewer can swap the leaf in place (via the guarded
// setCert) without invalidating configs already handed to http.Server/Client.
type Identity struct {
	certname string

	mu      sync.RWMutex
	cert    tls.Certificate
	caPEM   []byte
	caCert  *x509.Certificate // pinned CA, for verifying a CRL's signature
	caPool  *x509.CertPool
	revoked map[string]bool // serials on the CRL (string form); nil => no CRL, no check
}

func newIdentity(certname string, leaf *x509.Certificate, key *rsa.PrivateKey, caPEM, crlPEM []byte) (*Identity, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("cannot parse CA PEM")
	}
	caCert, err := pki.DecodeCert(caPEM)
	if err != nil {
		return nil, err
	}
	// A stored CRL is advisory defense-in-depth here (the CA enforces revocation
	// at its own handshake). Only a CRL genuinely signed by the pinned CA is
	// honored; a corrupt, unsigned, or wrong-issuer CRL is ignored rather than
	// (a) breaking a valid identity or (b) letting a forged CRL deny valid peers.
	revoked, _ := revokedSet(crlPEM, caCert)
	return &Identity{
		certname: certname,
		cert:     tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf},
		caPEM:    append([]byte(nil), caPEM...), // own a copy; the caller's slice can't mutate us
		caCert:   caCert,
		caPool:   pool,
		revoked:  revoked,
	}, nil
}

// revokedSet parses a CRL PEM into a set of revoked serials (string form),
// honoring it only if it is signed by caCert. An empty input is (nil, nil): no
// CRL, no revocation check.
func revokedSet(crlPEM []byte, caCert *x509.Certificate) (map[string]bool, error) {
	if len(crlPEM) == 0 {
		return nil, nil
	}
	blk, _ := pem.Decode(crlPEM)
	if blk == nil {
		return nil, errors.New("no PEM CRL found")
	}
	crl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil {
		return nil, err
	}
	// A CRL drives handshake rejection, so it must be provably from the pinned CA
	// — otherwise a tampered CRL could deny valid peers by listing their serials.
	if err := crl.CheckSignatureFrom(caCert); err != nil {
		return nil, fmt.Errorf("CRL is not signed by the pinned CA: %w", err)
	}
	set := make(map[string]bool, len(crl.RevokedCertificateEntries))
	for _, e := range crl.RevokedCertificateEntries {
		set[e.SerialNumber.String()] = true
	}
	return set, nil
}

// SetCRL updates the CRL this identity uses to reject revoked peers. An empty
// CRL clears the check. It errors on an unparseable or wrongly-signed CRL
// (unlike construction, which is lenient) so a caller refreshing it learns of a
// bad one.
func (i *Identity) SetCRL(crlPEM []byte) error {
	set, err := revokedSet(crlPEM, i.caCert)
	if err != nil {
		return err
	}
	i.mu.Lock()
	i.revoked = set
	i.mu.Unlock()
	return nil
}

// verifyNotRevoked rejects a handshake whose peer leaf serial is on this
// identity's CRL. With no CRL (or no peer cert) it is a no-op.
func (i *Identity) verifyNotRevoked(cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	i.mu.RLock()
	revoked := i.revoked[cs.PeerCertificates[0].SerialNumber.String()]
	i.mu.RUnlock()
	if revoked {
		return errors.New("peer certificate is revoked")
	}
	return nil
}

func (i *Identity) current() tls.Certificate {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.cert
}

// setCert swaps the live certificate; reserved for a future renewer. Callbacks
// in the TLS configs pick it up on the next handshake.
func (i *Identity) setCert(c tls.Certificate) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.cert = c
}

// Certname returns the identity's certname (its certificate CN).
func (i *Identity) Certname() string { return i.certname }

// Certificate returns the current leaf certificate + key.
func (i *Identity) Certificate() tls.Certificate { return i.current() }

// CAPool returns a pool holding the pinned CA, for verifying peers. It is a copy
// so a caller can't alter what this identity's TLS configs trust.
func (i *Identity) CAPool() *x509.CertPool { return i.caPool.Clone() }

// CACertPEM returns a copy of the pinned CA certificate as PEM.
func (i *Identity) CACertPEM() []byte { return append([]byte(nil), i.caPEM...) }

// ClientTLSConfig returns an outbound mTLS config: it presents this identity's
// certificate and verifies the server against the pinned CA. serverName is the
// expected server hostname ("" lets crypto/tls use the dialed host).
func (i *Identity) ClientTLSConfig(serverName string) *tls.Config {
	return &tls.Config{
		RootCAs:    i.caPool.Clone(), // a returned config must not be able to widen our trust
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c := i.current()
			return &c, nil
		},
		VerifyConnection: i.verifyNotRevoked, // refuse a revoked server
	}
}

// ServerTLSConfig returns an inbound mTLS config: it presents this identity's
// certificate and requires every client to present a CA-signed certificate
// (RequireAndVerifyClientCert).
func (i *Identity) ServerTLSConfig() *tls.Config {
	return &tls.Config{
		ClientCAs:  i.caPool.Clone(), // a returned config must not be able to widen our trust
		ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := i.current()
			return &c, nil
		},
		VerifyConnection: i.verifyNotRevoked, // refuse a revoked client
	}
}

// HTTPClient returns an *http.Client that authenticates with this identity and
// verifies servers against the pinned CA (verifying the dialed hostname). It
// clones http.DefaultTransport so proxy support, dial/handshake timeouts,
// keep-alives and HTTP/2 match Go's default client.
func (i *Identity) HTTPClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = i.ClientTLSConfig("")
	return &http.Client{Timeout: 30 * time.Second, Transport: tr}
}

// Listener returns a TLS listener on addr that requires CA-signed client certs.
func (i *Identity) Listener(addr string) (net.Listener, error) {
	return tls.Listen("tcp", addr, i.ServerTLSConfig())
}
