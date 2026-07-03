package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ncode/facts-ca/pki"
)

// TestObtainCARejectsAppendedCA proves the #1 finding is fixed: a fetched
// /certificate/ca body of [pinned CA, unrelated attacker CA] — whose first block
// matches the pin — is rejected outright (fail closed) rather than letting the
// appended, unchained CA widen the trust pool.
func TestObtainCARejectsAppendedCA(t *testing.T) {
	_, realCrt, err := pki.CreateCA("real-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, evilCrt, err := pki.CreateCA("evil-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Server returns the pinned CA followed by an unrelated attacker-appended CA.
	body := append(append([]byte(nil), pki.EncodeCert(realCrt)...), pki.EncodeCert(evilCrt)...)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	fp := pki.Fingerprints(realCrt.Raw)["SHA256"]
	e, err := newEnroller(Config{Server: strings.TrimPrefix(srv.URL, "https://"), Certname: "node1", CAFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.obtainCA(context.Background()); err == nil {
		t.Fatal("a CA response with an unrelated appended certificate must be rejected")
	}
}

// TestObtainCAAcceptsIssuerChain proves a legitimate CA bundle (puppetserver
// serves issuing+root) is preserved intact — the fix must not trim a real issuer
// chain, only reject unrelated appended certs.
func TestObtainCAAcceptsIssuerChain(t *testing.T) {
	rootKey, rootCrt, err := pki.CreateCA("root-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	interKey, interCrt := intermediateSignedBy(t, rootKey, rootCrt, "intermediate-ca")
	// Puppet-style bundle order: [issuing/intermediate, root].
	bundle := append(append([]byte(nil), pki.EncodeCert(interCrt)...), pki.EncodeCert(rootCrt)...)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bundle)
	}))
	t.Cleanup(srv.Close)

	e, err := newEnroller(Config{Server: strings.TrimPrefix(srv.URL, "https://"), Certname: "node1", TrustOnFirstUse: true})
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := e.obtainCA(context.Background())
	if err != nil {
		t.Fatalf("a legitimate issuer chain was rejected: %v", err)
	}
	if n := bytes.Count(caPEM, []byte("BEGIN CERTIFICATE")); n != 2 {
		t.Fatalf("trusted bundle has %d certs, want 2 (issuer chain preserved)", n)
	}
	// A leaf issued by the intermediate validates against the preserved bundle.
	leafKey, leafPEM := signedLeaf(t, interKey, interCrt, "node1")
	if err := validateIssuedCert(leafPEM, caPEM, "node1", leafKey); err != nil {
		t.Fatalf("leaf issued by the intermediate should validate against the bundle: %v", err)
	}
}

// intermediateSignedBy mints a CA certificate for cn signed by (parentKey,
// parentCrt), for testing multi-cert CA bundles.
func intermediateSignedBy(t *testing.T, parentKey *rsa.PrivateKey, parentCrt *x509.Certificate, cn string) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := pki.GenerateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCrt, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, crt
}

// TestIdentityRejectsRevokedPeer proves Identity transports enforce revocation:
// a server built from ServerTLSConfig() refuses a revoked client, still accepts a
// non-revoked one, and — with no CRL — preserves today's behavior.
func TestIdentityRejectsRevokedPeer(t *testing.T) {
	caKey, caCrt, err := pki.CreateCA("mesh-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pki.EncodeCert(caCrt)

	// The server leaf must carry a 127.0.0.1 SAN so the client's hostname check
	// passes and the only thing under test is the revocation of the *client*.
	serverKey, err := pki.GenerateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	serverCSR, err := pki.CreateCSR(serverKey, "server", []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.DecodeCSR(serverCSR)
	if err != nil {
		t.Fatal(err)
	}
	serverLeaf, err := pki.SignCSR(csr, caCrt, caKey, pki.SignOpts{AllowAltSAN: true})
	if err != nil {
		t.Fatal(err)
	}

	revokedKey, revokedPEM := signedLeaf(t, caKey, caCrt, "revoked-client")
	revokedLeaf, _ := pki.DecodeCert(revokedPEM)
	goodKey, goodPEM := signedLeaf(t, caKey, caCrt, "good-client")
	goodLeaf, _ := pki.DecodeCert(goodPEM)

	crlPEM, err := pki.CreateCRL(caCrt, caKey,
		[]pki.RevokedEntry{{Serial: revokedLeaf.SerialNumber, When: time.Now()}}, big.NewInt(1), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	clientCert := func(leaf *x509.Certificate, key any) tls.Certificate {
		return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	}

	// Identity holding a CRL listing the revoked client.
	idWithCRL, err := newIdentity("server", serverLeaf, serverKey, caPEM, crlPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake(t, idWithCRL.ServerTLSConfig(), clientCert(revokedLeaf, revokedKey), caPEM); err == nil {
		t.Fatal("revoked client was accepted by ServerTLSConfig")
	}
	if err := handshake(t, idWithCRL.ServerTLSConfig(), clientCert(goodLeaf, goodKey), caPEM); err != nil {
		t.Fatalf("non-revoked client was rejected: %v", err)
	}

	// No CRL => today's behavior: even the (elsewhere-revoked) client connects.
	idNoCRL, err := newIdentity("server", serverLeaf, serverKey, caPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake(t, idNoCRL.ServerTLSConfig(), clientCert(revokedLeaf, revokedKey), caPEM); err != nil {
		t.Fatalf("with no CRL a valid client must still connect: %v", err)
	}
}

// TestIdentityClientRejectsRevokedServer covers the client half of the
// revocation control (ClientTLSConfig "refuse a revoked server"): a client whose
// CRL lists the server's serial refuses it, while a non-revoked server connects.
func TestIdentityClientRejectsRevokedServer(t *testing.T) {
	caKey, caCrt, err := pki.CreateCA("mesh-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pki.EncodeCert(caCrt)
	revokedServer, revokedLeaf, _ := caSignedServerLeaf(t, caKey, caCrt, "server")
	goodServer, _, _ := caSignedServerLeaf(t, caKey, caCrt, "server")
	crlPEM, err := pki.CreateCRL(caCrt, caKey,
		[]pki.RevokedEntry{{Serial: revokedLeaf.SerialNumber, When: time.Now()}}, big.NewInt(1), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, clientPEM := signedLeaf(t, caKey, caCrt, "client")
	clientLeaf, _ := pki.DecodeCert(clientPEM)
	clientID, err := newIdentity("client", clientLeaf, clientKey, caPEM, crlPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := clientDial(t, revokedServer, clientID.ClientTLSConfig("127.0.0.1")); err == nil {
		t.Fatal("client connected to a revoked server")
	}
	if err := clientDial(t, goodServer, clientID.ClientTLSConfig("127.0.0.1")); err != nil {
		t.Fatalf("client rejected a non-revoked server: %v", err)
	}
}

// TestCRLSignatureVerified proves a CRL is honored only if signed by the pinned
// CA: a forged CRL cannot deny a valid peer, SetCRL rejects it, and a genuine CA
// CRL supplied via SetCRL takes effect (and can be cleared).
func TestCRLSignatureVerified(t *testing.T) {
	caKey, caCrt, err := pki.CreateCA("real-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, otherCrt, err := pki.CreateCA("attacker-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pki.EncodeCert(caCrt)
	_, serverLeaf, serverKey := caSignedServerLeaf(t, caKey, caCrt, "server")
	clientKey, clientPEM := signedLeaf(t, caKey, caCrt, "client")
	clientLeaf, _ := pki.DecodeCert(clientPEM)
	clientCert := tls.Certificate{Certificate: [][]byte{clientLeaf.Raw}, PrivateKey: clientKey, Leaf: clientLeaf}

	entries := []pki.RevokedEntry{{Serial: clientLeaf.SerialNumber, When: time.Now()}}
	goodCRL, err := pki.CreateCRL(caCrt, caKey, entries, big.NewInt(1), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	forgedCRL, err := pki.CreateCRL(otherCrt, otherKey, entries, big.NewInt(1), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// A forged CRL (attacker-signed) listing a valid client is ignored at
	// construction — it must not be able to deny a legitimate peer.
	id, err := newIdentity("server", serverLeaf, serverKey, caPEM, forgedCRL)
	if err != nil {
		t.Fatal(err)
	}
	if err := handshake(t, id.ServerTLSConfig(), clientCert, caPEM); err != nil {
		t.Fatalf("forged CRL denied a valid peer: %v", err)
	}
	// SetCRL rejects an attacker-signed CRL outright.
	if err := id.SetCRL(forgedCRL); err == nil {
		t.Fatal("SetCRL accepted a CRL not signed by the pinned CA")
	}
	// A genuine CA-signed CRL via SetCRL takes effect.
	if err := id.SetCRL(goodCRL); err != nil {
		t.Fatalf("SetCRL(good) = %v", err)
	}
	if err := handshake(t, id.ServerTLSConfig(), clientCert, caPEM); err == nil {
		t.Fatal("after SetCRL(good) the revoked client was still accepted")
	}
	// Clearing the CRL restores acceptance.
	if err := id.SetCRL(nil); err != nil {
		t.Fatal(err)
	}
	if err := handshake(t, id.ServerTLSConfig(), clientCert, caPEM); err != nil {
		t.Fatalf("SetCRL(nil) should clear the check: %v", err)
	}
}

// TestObtainCACertPinRejectsAppendedCA covers the CACert-pin branch of obtainCA
// (the sibling of the fingerprint/TOFU path): a multi-block CACert with an
// unrelated appended certificate is rejected outright.
func TestObtainCACertPinRejectsAppendedCA(t *testing.T) {
	_, realCrt, err := pki.CreateCA("real-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, evilCrt, err := pki.CreateCA("evil-ca", 2048, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	multi := append(append([]byte(nil), pki.EncodeCert(realCrt)...), pki.EncodeCert(evilCrt)...)
	e, err := newEnroller(Config{
		Server:        "ca.example.com",
		Certname:      "node1",
		CACert:        multi,
		CAFingerprint: pki.Fingerprints(realCrt.Raw)["SHA256"],
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.obtainCA(context.Background()); err == nil { // CACert branch: no network
		t.Fatal("a pinned CACert with an unrelated appended certificate must be rejected")
	}
}

// caSignedServerLeaf returns a CA-signed server certificate that carries a
// 127.0.0.1 SAN, so a client's hostname check passes and revocation is the only
// thing under test.
func caSignedServerLeaf(t *testing.T, caKey *rsa.PrivateKey, caCrt *x509.Certificate, cn string) (tls.Certificate, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := pki.GenerateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := pki.CreateCSR(key, cn, []string{"127.0.0.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.DecodeCSR(csrPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.SignCSR(csr, caCrt, caKey, pki.SignOpts{AllowAltSAN: true})
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}, leaf, key
}

// clientDial stands up a one-shot server presenting serverCert and dials it with
// clientCfg, returning the client-side error (nil on success). A client-side
// VerifyConnection rejection surfaces directly from Dial, so no read-back dance
// is needed.
func clientDial(t *testing.T, serverCert tls.Certificate, clientCfg *tls.Config) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.(*tls.Conn).HandshakeContext(context.Background())
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

// handshake dials a one-shot TLS listener built from serverCfg, presenting
// clientCert, and returns a non-nil error iff the connection was refused. A
// server-side VerifyConnection rejection surfaces to a TLS 1.3 client only on
// the first read (not from Dial), so the server writes a success byte the client
// reads back: no byte => refused.
func handshake(t *testing.T, serverCfg *tls.Config, clientCert tls.Certificate, caPEM []byte) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		tc := conn.(*tls.Conn)
		if err := tc.HandshakeContext(context.Background()); err != nil {
			return // rejected: send nothing; the client sees an alert/close
		}
		_, _ = tc.Write([]byte("k")) // accepted
	}()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      pool,
		ServerName:   "127.0.0.1",
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		return err // server refused after the handshake (or closed without sending)
	}
	return nil
}
