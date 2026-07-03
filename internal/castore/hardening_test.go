package castore

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/ncode/facts-ca/pki"
)

// TestCRLNumberStrictlyIncreases proves CRL numbers are monotonic across
// regenerations, even two within the same second (which now.Unix() would
// collide on).
func TestCRLNumberStrictlyIncreases(t *testing.T) {
	ca := mustInit(t, Options{})
	for _, n := range []string{"n1", "n2"} {
		if _, err := ca.SubmitCSR(n, csrFor(t, n)); err != nil {
			t.Fatal(err)
		}
		if err := ca.Sign(n, pki.SignOpts{}); err != nil {
			t.Fatal(err)
		}
	}
	num := func() int64 {
		crl, err := ca.parseCRLLocked()
		if err != nil || crl == nil {
			t.Fatalf("parse CRL: %v", err)
		}
		return crl.Number.Int64()
	}
	n0 := num() // Init wrote CRL number 1
	if err := ca.Revoke("n1"); err != nil {
		t.Fatal(err)
	}
	n1 := num()
	if err := ca.Revoke("n2"); err != nil {
		t.Fatal(err)
	}
	n2 := num()
	if !(n1 > n0 && n2 > n1) {
		t.Fatalf("CRL numbers not strictly increasing: %d, %d, %d", n0, n1, n2)
	}
}

// TestServerLeafReMintedOnHostnameChange proves a persisted server leaf is
// re-minted when it no longer covers the requested names, and reused when it
// still does.
func TestServerLeafReMintedOnHostnameChange(t *testing.T) {
	ca := mustInit(t, Options{})
	a, err := ca.ServerTLSCert([]string{"host-a.example"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.ServerTLSCert([]string{"host-b.example"}) // not covered by a
	if err != nil {
		t.Fatal(err)
	}
	if a.Leaf.SerialNumber.Cmp(b.Leaf.SerialNumber) == 0 {
		t.Fatal("stale server leaf reused for a hostname it does not cover")
	}
	if err := b.Leaf.VerifyHostname("host-b.example"); err != nil {
		t.Fatalf("re-minted leaf does not cover host-b.example: %v", err)
	}
	again, err := ca.ServerTLSCert([]string{"host-b.example"}) // now covered => reuse
	if err != nil {
		t.Fatal(err)
	}
	if again.Leaf.SerialNumber.Cmp(b.Leaf.SerialNumber) != 0 {
		t.Fatal("server leaf re-minted despite still covering the requested name")
	}
}

// TestReservedAndOversizedCertnameRejected proves the reserved certname "ca" and
// an over-length certname are refused at submit time.
func TestReservedAndOversizedCertnameRejected(t *testing.T) {
	ca := mustInit(t, Options{})
	if _, err := ca.SubmitCSR("ca", csrFor(t, "ca")); err == nil {
		t.Fatal("SubmitCSR accepted the reserved certname \"ca\"")
	}
	long := string(bytes.Repeat([]byte("a"), 252))
	if _, err := ca.SubmitCSR(long, csrFor(t, long)); err == nil {
		t.Fatal("SubmitCSR accepted an over-length certname")
	}
}

// TestIsRevokedHonorsExternalCRLWrite proves handshake revocation is not stale
// against an offline `revoke` in another process: after a second CA instance
// (sharing the cadir) revokes, the first instance's IsRevoked reloads from the
// changed CRL file rather than trusting a warm in-process cache.
func TestIsRevokedHonorsExternalCRLWrite(t *testing.T) {
	dir := t.TempDir()
	ca, err := Init(dir, "test-ca", 2048, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.SubmitCSR("node", csrFor(t, "node")); err != nil {
		t.Fatal(err)
	}
	if err := ca.Sign("node", pki.SignOpts{}); err != nil {
		t.Fatal(err)
	}
	leaf := mustCert(t, ca, "node")
	if rev, err := ca.IsRevoked(leaf.SerialNumber); err != nil || rev { // warm the cache
		t.Fatalf("IsRevoked before revoke = %v, %v", rev, err)
	}
	other, err := Open(dir, Options{}) // a separate process/instance on the same cadir
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Revoke("node"); err != nil {
		t.Fatal(err)
	}
	if rev, err := ca.IsRevoked(leaf.SerialNumber); err != nil || !rev {
		t.Fatalf("IsRevoked after external revoke = %v, %v; want revoked", rev, err)
	}
}

// TestMissingCRLFailsLoud proves a deleted ca_crl.pem is an error, not a silent
// "no revocations" that would let Revoke rewrite the CRL from an empty list.
func TestMissingCRLFailsLoud(t *testing.T) {
	ca := mustInit(t, Options{})
	if _, err := ca.SubmitCSR("node", csrFor(t, "node")); err != nil {
		t.Fatal(err)
	}
	if err := ca.Sign("node", pki.SignOpts{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(ca.dir, "ca_crl.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Status("node"); err == nil {
		t.Fatal("Status with a missing CRL = nil error, want failure")
	}
	if err := ca.Revoke("node"); err == nil {
		t.Fatal("Revoke with a missing CRL = nil error, want failure")
	}
}

// TestRevokeFailsLoudLeavesCRLIntact proves a failed CRL rewrite (here: an
// unwritable cadir) surfaces an error and does not corrupt or empty the CRL.
func TestRevokeFailsLoudLeavesCRLIntact(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "plan9" {
		t.Skip("directory-permission failure injection is POSIX-specific")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	ca := mustInit(t, Options{})
	if _, err := ca.SubmitCSR("node", csrFor(t, "node")); err != nil {
		t.Fatal(err)
	}
	if err := ca.Sign("node", pki.SignOpts{}); err != nil {
		t.Fatal(err)
	}
	crlPath := filepath.Join(ca.dir, "ca_crl.pem")
	before, err := os.ReadFile(crlPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ca.dir, 0o500); err != nil { // read+exec, no write => temp create fails
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(ca.dir, 0o755) })
	err = ca.Revoke("node")
	_ = os.Chmod(ca.dir, 0o755)
	if err == nil {
		t.Fatal("Revoke succeeded despite an unwritable cadir")
	}
	after, rerr := os.ReadFile(crlPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("CRL changed despite the failed write")
	}
}
