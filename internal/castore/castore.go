// Package castore is the facts-ca-server's on-disk certificate authority: it
// owns the cadir (ca_crt/ca_key/ca_crl/serial/inventory and the signed/ and
// requests/ trees), and implements submit/sign/revoke/list with autosign.
//
// The layout mirrors puppetserver's cadir so the files are inspectable with the
// same tools and an operator can point either at the other.
package castore

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ncode/facts-ca/internal/atomicfile"
	"github.com/ncode/facts-ca/internal/capi"
	"github.com/ncode/facts-ca/internal/ppext"
	"github.com/ncode/facts-ca/pki"
)

// ValidName reports whether name is a safe, Puppet-style certname (shared with
// the client via capi so both guard filesystem paths identically).
func ValidName(name string) bool { return capi.ValidCertname(name) }

// CA is a loaded certificate authority rooted at a cadir.
type CA struct {
	dir string
	log *slog.Logger

	mu  sync.Mutex // guards serial file, inventory, signed/ and requests/ writes
	key *rsa.PrivateKey
	crt *x509.Certificate

	// revokedCache is the parsed CRL's serial set, guarded by mu. nil means
	// "not loaded"; writeCRL invalidates it, and IsRevoked also reloads when the
	// CRL file changes on disk (revokedStamp), so an offline `revoke` in another
	// process is honored without a restart.
	revokedCache map[string]bool
	revokedStamp string // ca_crl.pem "modtime-size" the cache was built from

	ttl           time.Duration // issued-cert lifetime (ca_ttl)
	autosignAll   bool          // sign every incoming CSR (insecure; == `autosign = true`)
	allowAltSAN   bool          // honor agent-requested subjectAltNames (Puppet default: false)
	policyExe     string
	policyTimeout time.Duration
}

// Options configure Init/Open.
type Options struct {
	TTL                      time.Duration // issued cert lifetime; 0 => pki.DefaultCATTL
	AutosignAll              bool
	AllowAltSAN              bool // honor SANs in agent CSRs; default false matches puppetserver
	AutosignPolicyExecutable string
	AutosignPolicyTimeout    time.Duration
	Logger                   *slog.Logger // optional; nil => no logging
}

func (o Options) logger() *slog.Logger {
	if o.Logger != nil {
		return o.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func validateOptions(opts Options) (Options, error) {
	if opts.AutosignPolicyTimeout < 0 {
		return Options{}, errors.New("AutosignPolicyTimeout must be positive")
	}
	if opts.AutosignPolicyExecutable == "" {
		if opts.AutosignPolicyTimeout != 0 {
			return Options{}, errors.New("AutosignPolicyTimeout requires AutosignPolicyExecutable")
		}
		return opts, nil
	}
	if !opts.AutosignAll {
		return Options{}, errors.New("AutosignPolicyExecutable requires AutosignAll")
	}
	if !filepath.IsAbs(opts.AutosignPolicyExecutable) {
		return Options{}, errors.New("AutosignPolicyExecutable must be absolute")
	}
	st, err := os.Stat(opts.AutosignPolicyExecutable)
	if err != nil {
		return Options{}, fmt.Errorf("stat AutosignPolicyExecutable: %w", err)
	}
	if st.IsDir() {
		return Options{}, errors.New("AutosignPolicyExecutable must not be a directory")
	}
	if opts.AutosignPolicyTimeout == 0 {
		opts.AutosignPolicyTimeout = defaultAutosignPolicyTimeout
	}
	return opts, nil
}

func (c *CA) path(parts ...string) string {
	return filepath.Join(append([]string{c.dir}, parts...)...)
}

// Init creates a fresh CA in dir (failing if one already exists) and returns it.
func Init(dir, caName string, bits int, opts Options) (*CA, error) {
	opts, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, "ca_crt.pem")); err == nil {
		return nil, fmt.Errorf("CA already initialized at %s", dir)
	}
	for _, sub := range []string{"", "signed", "requests"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			return nil, err
		}
	}
	key, crt, err := pki.CreateCA(caName, bits, 0, 0)
	if err != nil {
		return nil, err
	}
	c := &CA{dir: dir, log: opts.logger(), key: key, crt: crt, ttl: opts.TTL, autosignAll: opts.AutosignAll, allowAltSAN: opts.AllowAltSAN, policyExe: opts.AutosignPolicyExecutable, policyTimeout: opts.AutosignPolicyTimeout}
	if c.ttl <= 0 {
		c.ttl = pki.DefaultCATTL
	}
	pub, err := pki.EncodePublicKey(key)
	if err != nil {
		return nil, err
	}
	// Write every file EXCEPT ca_crt.pem first: ca_crt.pem is the "already
	// initialized" sentinel Init checks above, so publishing it last means a
	// crash mid-Init can never wedge the dir into a state Init refuses yet Open
	// cannot load.
	writes := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"ca_key.pem", pki.EncodePrivateKey(key), 0o600},
		{"ca_pub.pem", pub, 0o644},
		{"serial", []byte("0002\n"), 0o644}, // CA itself is serial 1
		{"inventory.txt", nil, 0o644},
	}
	for _, w := range writes {
		if err := atomicfile.WriteFile(filepath.Join(dir, w.name), w.data, w.mode); err != nil {
			return nil, err
		}
	}
	if err := c.writeCRL(nil); err != nil {
		return nil, err
	}
	c.appendInventory(crt)
	if err := atomicfile.WriteFile(filepath.Join(dir, "ca_crt.pem"), pki.EncodeCert(crt), 0o644); err != nil {
		return nil, err
	}
	return c, nil
}

// ErrNoCA reports that dir holds no CA yet (ca_crt.pem is absent), so a caller
// can distinguish "not initialized" from a real config error like a missing key
// or a permission problem. Only this precise case means "go ahead and Init".
var ErrNoCA = errors.New("no CA at dir (ca_crt.pem absent)")

// Open loads an existing CA from dir.
func Open(dir string, opts Options) (*CA, error) {
	opts, err := validateOptions(opts)
	if err != nil {
		return nil, err
	}
	crtPEM, err := os.ReadFile(filepath.Join(dir, "ca_crt.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCA
	} else if err != nil {
		return nil, fmt.Errorf("read CA cert: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, "ca_key.pem"))
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	crt, err := pki.DecodeCert(crtPEM)
	if err != nil {
		return nil, err
	}
	key, err := pki.DecodePrivateKey(keyPEM)
	if err != nil {
		return nil, err
	}
	c := &CA{dir: dir, log: opts.logger(), key: key, crt: crt, ttl: opts.TTL, autosignAll: opts.AutosignAll, allowAltSAN: opts.AllowAltSAN, policyExe: opts.AutosignPolicyExecutable, policyTimeout: opts.AutosignPolicyTimeout}
	if c.ttl <= 0 {
		c.ttl = pki.DefaultCATTL
	}
	return c, nil
}

// Cert and Key expose the CA material for building the server's TLS config.
func (c *CA) Cert() *x509.Certificate { return c.crt }
func (c *CA) Key() *rsa.PrivateKey    { return c.key }
func (c *CA) CertPEM() []byte         { return pki.EncodeCert(c.crt) }

// SetAutosignAll toggles blanket autosigning at runtime.
func (c *CA) SetAutosignAll(v bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.autosignAll = v
}

// --- CSR intake -----------------------------------------------------------

var ErrNotFound = errors.New("not found")

// SubmitCSR stores a pending CSR for name. If the CSR's CN does not match name,
// or a cert/CSR already exists, it errors. When autosign matches, the CSR is
// signed immediately and true is returned.
func (c *CA) SubmitCSR(name string, csrPEM []byte) (signed bool, err error) {
	return c.submitCSR(name, csrPEM, "")
}

func (c *CA) SubmitCSRFromIP(name string, csrPEM []byte, sourceIP string) (signed bool, err error) {
	return c.submitCSR(name, csrPEM, sourceIP)
}

func (c *CA) submitCSR(name string, csrPEM []byte, sourceIP string) (signed bool, err error) {
	c.mu.Lock()
	autosignAll, policyExe, policyTimeout := c.autosignAll, c.policyExe, c.policyTimeout
	c.mu.Unlock()

	if !ValidName(name) {
		return false, fmt.Errorf("invalid certname %q", name)
	}
	csr, err := pki.DecodeCSR(csrPEM)
	if err != nil {
		return false, fmt.Errorf("bad CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return false, fmt.Errorf("CSR signature invalid: %w", err)
	}
	if csr.Subject.CommonName != name {
		return false, fmt.Errorf("CSR CN %q does not match certname %q", csr.Subject.CommonName, name)
	}

	var input policyInput
	if autosignAll && policyExe != "" {
		input, err = buildPolicyInput(name, csr, sourceIP)
		if err != nil {
			return false, err
		}
	}

	c.mu.Lock()
	if _, err := os.Stat(c.path("signed", name+".pem")); err == nil {
		c.mu.Unlock()
		return false, fmt.Errorf("certificate already signed for %q", name)
	}
	reqPath := c.path("requests", name+".pem")
	if existing, err := os.ReadFile(reqPath); err == nil {
		// A re-submission of the same CSR is idempotent; a different one is
		// rejected so we never silently replace an operator-reviewed request.
		if !bytes.Equal(existing, csrPEM) {
			c.mu.Unlock()
			return false, fmt.Errorf("a different certificate request already exists for %q", name)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		c.mu.Unlock()
		return false, err
	}
	if err := atomicfile.WriteFile(reqPath, csrPEM, 0o644); err != nil {
		c.mu.Unlock()
		return false, err
	}
	if !autosignAll {
		c.mu.Unlock()
		return false, nil
	}
	if policyExe == "" {
		if err := c.signLocked(name, pki.SignOpts{TTL: c.ttl, AllowAltSAN: c.allowAltSAN}); err != nil {
			c.mu.Unlock()
			return false, err
		}
		c.mu.Unlock()
		return true, nil
	}
	c.mu.Unlock()

	switch result := runAutosignPolicy(context.Background(), policyExe, policyTimeout, input); result.outcome {
	case policyDenied:
		c.log.Warn("autosign policy denied CSR", "certname", name, "stderr", result.stderr)
		return false, nil
	case policyError:
		// Fail closed: an unusable policy must not sign. Surface it for operators.
		c.log.Error("autosign policy error", "certname", name, "stderr", result.stderr, "err", result.err)
		return false, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	current, err := os.ReadFile(reqPath)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if !bytes.Equal(current, csrPEM) {
		return false, nil
	}
	if _, err := os.Stat(c.path("signed", name+".pem")); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := c.signLocked(name, pki.SignOpts{TTL: c.ttl, AllowAltSAN: c.allowAltSAN}); err != nil {
		return false, err
	}
	return true, nil
}

// GetCSR returns the pending CSR PEM for name.
func (c *CA) GetCSR(name string) ([]byte, error) {
	if !ValidName(name) {
		return nil, ErrNotFound
	}
	b, err := os.ReadFile(c.path("requests", name+".pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

// DeleteCSR removes a pending CSR.
func (c *CA) DeleteCSR(name string) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	err := os.Remove(c.path("requests", name+".pem"))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

// GetCert returns a signed cert PEM. name=="ca" returns the CA certificate.
func (c *CA) GetCert(name string) ([]byte, error) {
	if name == "ca" {
		return c.CertPEM(), nil
	}
	if !ValidName(name) {
		return nil, ErrNotFound
	}
	b, err := os.ReadFile(c.path("signed", name+".pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	return b, err
}

// --- signing / revoking ---------------------------------------------------

// Sign issues a cert for a pending CSR. opts.TTL defaults to the CA's ttl.
func (c *CA) Sign(name string, opts pki.SignOpts) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if opts.TTL <= 0 {
		opts.TTL = c.ttl
	}
	opts.AllowAltSAN = c.allowAltSAN
	return c.signLocked(name, opts)
}

// signLocked must hold c.mu.
func (c *CA) signLocked(name string, opts pki.SignOpts) error {
	csrPEM, err := os.ReadFile(c.path("requests", name+".pem"))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	csr, err := pki.DecodeCSR(csrPEM)
	if err != nil {
		return err
	}
	serial, err := c.nextSerialLocked()
	if err != nil {
		return err
	}
	opts.Serial = serial
	// Copy Puppet trusted-fact extensions from the CSR into the cert, as
	// puppetserver does (registered/private/auth namespaces only).
	opts.ExtraExtensions = append(opts.ExtraExtensions, ppext.AllowedFromCSR(csr.Extensions)...)
	leaf, err := pki.SignCSR(csr, c.crt, c.key, opts)
	if err != nil {
		return err
	}
	if err := atomicfile.WriteFile(c.path("signed", name+".pem"), pki.EncodeCert(leaf), 0o644); err != nil {
		return err
	}
	c.appendInventory(leaf)
	_ = os.Remove(c.path("requests", name+".pem")) // request fulfilled
	return nil
}

// Revoke adds name's serial to the CRL. The signed cert file is kept (Puppet
// keeps it too) but the serial is listed as revoked.
func (c *CA) Revoke(name string) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.revokeLocked(name)
}

// revokeLocked adds name's serial to the CRL. c.mu must be held.
func (c *CA) revokeLocked(name string) error {
	b, err := os.ReadFile(c.path("signed", name+".pem"))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	crt, err := pki.DecodeCert(b)
	if err != nil {
		return err
	}
	revoked, err := c.readRevokedLocked()
	if err != nil {
		return err // never rewrite the CRL from a lost/unreadable revocation list
	}
	for _, r := range revoked {
		if r.Serial.Cmp(crt.SerialNumber) == 0 {
			return nil // already revoked
		}
	}
	revoked = append(revoked, pki.RevokedEntry{Serial: crt.SerialNumber, When: time.Now()})
	return c.writeCRL(revoked)
}

// --- status / listing -----------------------------------------------------

// Status returns the certificate_status JSON for one name (signed, requested or
// revoked). Returns ErrNotFound if neither a cert nor a CSR exists.
func (c *CA) Status(name string) (capi.CertStatus, error) {
	if !ValidName(name) {
		return capi.CertStatus{}, ErrNotFound
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked(name)
}

// Statuses lists every known certname (signed + pending).
func (c *CA) Statuses() ([]capi.CertStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	names := map[string]struct{}{}
	for _, sub := range []string{"signed", "requests"} {
		entries, err := os.ReadDir(c.path(sub))
		if err != nil {
			return nil, err // don't report a partial list as success
		}
		for _, e := range entries {
			names[strings.TrimSuffix(e.Name(), ".pem")] = struct{}{}
		}
	}
	revoked, err := c.readRevokedLocked()
	if err != nil {
		return nil, err // a corrupt CRL must not silently report revoked certs as signed
	}
	out := make([]capi.CertStatus, 0, len(names))
	for n := range names {
		st, err := c.statusWithRevokedLocked(n, revoked)
		if err != nil {
			continue
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (c *CA) statusLocked(name string) (capi.CertStatus, error) {
	st := capi.CertStatus{Name: name}
	if b, err := os.ReadFile(c.path("signed", name+".pem")); err == nil {
		crt, err := pki.DecodeCert(b)
		if err != nil {
			return st, err
		}
		st.State = capi.StateSigned
		revoked, err := c.readRevokedLocked()
		if err != nil {
			return st, err
		}
		for _, r := range revoked {
			if r.Serial.Cmp(crt.SerialNumber) == 0 {
				st.State = capi.StateRevoked
			}
		}
		fillCertFields(&st, crt)
		return st, nil
	}
	return c.statusRequestLocked(name, st)
}

func (c *CA) statusWithRevokedLocked(name string, revoked []pki.RevokedEntry) (capi.CertStatus, error) {
	st := capi.CertStatus{Name: name}
	if b, err := os.ReadFile(c.path("signed", name+".pem")); err == nil {
		crt, err := pki.DecodeCert(b)
		if err != nil {
			return st, err
		}
		st.State = capi.StateSigned
		for _, r := range revoked {
			if r.Serial.Cmp(crt.SerialNumber) == 0 {
				st.State = capi.StateRevoked
			}
		}
		fillCertFields(&st, crt)
		return st, nil
	}
	return c.statusRequestLocked(name, st)
}

func (c *CA) statusRequestLocked(name string, st capi.CertStatus) (capi.CertStatus, error) {
	if b, err := os.ReadFile(c.path("requests", name+".pem")); err == nil {
		csr, err := pki.DecodeCSR(b)
		if err != nil {
			return st, err
		}
		st.State = capi.StateRequested
		st.Fingerprints = pki.Fingerprints(csr.Raw)
		st.Fingerprint = st.Fingerprints["default"]
		st.SubjectAltN = sans(csr.DNSNames, csr.IPAddresses)
		st.DNSAltN = st.SubjectAltN
		st.AuthzExtensions = ppext.AuthExtensions(csr.Extensions)
		return st, nil
	}
	return st, ErrNotFound
}

func fillCertFields(st *capi.CertStatus, crt *x509.Certificate) {
	st.Fingerprints = pki.Fingerprints(crt.Raw)
	st.Fingerprint = st.Fingerprints["default"]
	st.SerialNumber = json.Number(crt.SerialNumber.String())
	st.NotBefore = crt.NotBefore.UTC().Format(time.RFC3339)
	st.NotAfter = crt.NotAfter.UTC().Format(time.RFC3339)
	st.SubjectAltN = sans(crt.DNSNames, crt.IPAddresses)
	st.DNSAltN = st.SubjectAltN
	st.AuthzExtensions = ppext.AuthExtensions(crt.Extensions)
}

func sans(dns []string, ips []net.IP) []string {
	out := make([]string, 0, len(dns)+len(ips))
	for _, d := range dns {
		out = append(out, "DNS:"+d)
	}
	for _, ip := range ips {
		out = append(out, "IP:"+ip.String())
	}
	return out
}

// --- serial / inventory / CRL --------------------------------------------

func (c *CA) nextSerialLocked() (*big.Int, error) {
	b, err := os.ReadFile(c.path("serial"))
	if err != nil {
		return nil, err
	}
	cur, ok := new(big.Int).SetString(strings.TrimSpace(string(b)), 16)
	if !ok {
		return nil, fmt.Errorf("corrupt serial file %q", strings.TrimSpace(string(b)))
	}
	next := new(big.Int).Add(cur, big.NewInt(1))
	if err := atomicfile.WriteFile(c.path("serial"), fmt.Appendf(nil, "%04X\n", next), 0o644); err != nil {
		return nil, err
	}
	return cur, nil
}

// appendInventory writes an OpenSSL/Puppet-style inventory line. Best-effort.
func (c *CA) appendInventory(crt *x509.Certificate) {
	line := fmt.Sprintf("0x%04X %s %s /CN=%s\n",
		crt.SerialNumber,
		puppetTime(crt.NotBefore), puppetTime(crt.NotAfter),
		crt.Subject.CommonName)
	f, err := os.OpenFile(c.path("inventory.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	_, _ = f.WriteString(line)
}

func puppetTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05") + "UTC" }

// parseCRLLocked reads and parses the current CRL. A missing CRL is (nil, nil)
// — "no revocations yet". A present-but-unreadable/corrupt CRL is an error, so
// callers never silently treat a lost revocation list as empty.
func (c *CA) parseCRLLocked() (*x509.RevocationList, error) {
	b, err := os.ReadFile(c.path("ca_crl.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("corrupt CRL %s: no PEM block", c.path("ca_crl.pem"))
	}
	crl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("corrupt CRL %s: %w", c.path("ca_crl.pem"), err)
	}
	return crl, nil
}

// readRevokedLocked parses the current CRL back into serial entries so we can
// append without losing prior revocations. An unreadable, corrupt, or missing
// CRL is an error, not an empty list: an initialized CA always has a CRL (Init
// writes it), so a missing one means loss/tampering and must not silently reset
// revocations. (Init seeds the first CRL via writeCRL, which tolerates absence.)
func (c *CA) readRevokedLocked() ([]pki.RevokedEntry, error) {
	crl, err := c.parseCRLLocked()
	if err != nil {
		return nil, err
	}
	if crl == nil {
		return nil, fmt.Errorf("CRL %s is missing", c.path("ca_crl.pem"))
	}
	out := make([]pki.RevokedEntry, 0, len(crl.RevokedCertificateEntries))
	for _, e := range crl.RevokedCertificateEntries {
		out = append(out, pki.RevokedEntry{Serial: e.SerialNumber, When: e.RevocationTime})
	}
	return out, nil
}

// IsRevoked reports whether serial is on the current CRL. It caches the parsed
// serial set (invalidated by writeCRL) so the TLS handshake check is a map
// lookup, and returns an error on a corrupt CRL so the handshake fails closed.
func (c *CA) IsRevoked(serial *big.Int) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	stamp := c.crlStampLocked()
	if c.revokedCache == nil || stamp != c.revokedStamp {
		revoked, err := c.readRevokedLocked()
		if err != nil {
			return false, err
		}
		c.revokedCache = make(map[string]bool, len(revoked))
		for _, r := range revoked {
			c.revokedCache[r.Serial.String()] = true
		}
		c.revokedStamp = stamp
	}
	return c.revokedCache[serial.String()], nil
}

// crlStampLocked identifies the current ca_crl.pem by modtime+size so IsRevoked
// reloads when another process rewrites the CRL (e.g. the offline `revoke` CLI).
// A stat error yields "", which differs from any real stamp and forces a reload
// whose readRevokedLocked then surfaces the underlying problem.
func (c *CA) crlStampLocked() string {
	fi, err := os.Stat(c.path("ca_crl.pem"))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d-%d", fi.ModTime().UnixNano(), fi.Size())
}

func (c *CA) writeCRL(revoked []pki.RevokedEntry) error {
	// Strictly increase the CRL number across regenerations (even two in the
	// same second, or after a clock rollback) by deriving it from the current
	// CRL rather than from wall-clock time.
	crl, err := c.parseCRLLocked()
	if err != nil {
		return err
	}
	number := big.NewInt(1)
	if crl != nil && crl.Number != nil { // an imported CRL may lack the CRLNumber ext
		number.Add(crl.Number, big.NewInt(1))
	}
	crlPEM, err := pki.CreateCRL(c.crt, c.key, revoked, number, 0)
	if err != nil {
		return err
	}
	if err := atomicfile.WriteFile(c.path("ca_crl.pem"), crlPEM, 0o644); err != nil {
		return err
	}
	c.revokedCache = nil // invalidate: revocation takes effect on the next check
	return nil
}

// CRL returns the current CRL PEM.
func (c *CA) CRL() ([]byte, error) { return os.ReadFile(c.path("ca_crl.pem")) }

// Clean revokes a host's signed cert, then removes it and any pending CSR
// (DELETE certificate_status).
func (c *CA) Clean(name string) error {
	if !ValidName(name) {
		return ErrNotFound
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.revokeLocked(name); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("revoke: %w", err)
	}
	requestErr := os.Remove(c.path("requests", name+".pem"))
	if requestErr != nil && !errors.Is(requestErr, os.ErrNotExist) {
		return requestErr
	}
	certErr := os.Remove(c.path("signed", name+".pem"))
	if certErr != nil && !errors.Is(certErr, os.ErrNotExist) {
		return certErr
	}
	if errors.Is(requestErr, os.ErrNotExist) && errors.Is(certErr, os.ErrNotExist) {
		return ErrNotFound
	}
	return nil
}

// ServerTLSCert loads or issues the server's own leaf cert (CN=names[0], SANs
// = names) signed by this CA, and returns it as a chain (leaf + CA) ready for a
// tls.Config. Persisted as server_crt.pem / server_key.pem in the cadir.
func (c *CA) ServerTLSCert(names []string) (tls.Certificate, error) {
	if len(names) == 0 {
		return tls.Certificate{}, errors.New("at least one server TLS name is required")
	}
	// Serialize the whole load-or-mint sequence so concurrent first-use can't
	// race two key generations into mismatched server_crt.pem/server_key.pem.
	// (Cross-process callers remain the documented single-writer limitation.)
	c.mu.Lock()
	defer c.mu.Unlock()
	crtPath, keyPath := c.path("server_crt.pem"), c.path("server_key.pem")
	if cb, err := os.ReadFile(crtPath); err == nil {
		if kb, err := os.ReadFile(keyPath); err == nil {
			leaf, err := pki.DecodeCert(cb)
			if err != nil {
				return tls.Certificate{}, err
			}
			key, err := pki.DecodePrivateKey(kb)
			if err != nil {
				return tls.Certificate{}, err
			}
			// Reuse only if the persisted leaf still covers every requested name
			// AND its key matches — a crash between the two atomic writes could
			// leave a cert and key from different generations, which would fail
			// TLS later. Either mismatch falls through to a fresh mint.
			if coversAllNames(leaf, names) && keyMatchesLeaf(key, leaf) {
				return tls.Certificate{Certificate: [][]byte{leaf.Raw, c.crt.Raw}, PrivateKey: key, Leaf: leaf}, nil
			}
		}
	}
	key, err := pki.GenerateKey(0)
	if err != nil {
		return tls.Certificate{}, err
	}
	csrPEM, err := pki.CreateCSR(key, names[0], names, nil)
	if err != nil {
		return tls.Certificate{}, err
	}
	csr, err := pki.DecodeCSR(csrPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := c.nextSerialLocked() // c.mu already held for the whole method
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := pki.SignCSR(csr, c.crt, c.key, pki.SignOpts{Serial: serial, TTL: c.ttl, AllowAltSAN: true})
	if err != nil {
		return tls.Certificate{}, err
	}
	// Write the key before the cert: if a crash interrupts between the two, the
	// leftover pair is key(new)+cert(old), which the reuse guard rejects (the old
	// cert fails coversAllNames for the new names, or keyMatchesLeaf catches the
	// mismatch), forcing a clean re-mint instead of serving a mismatched pair.
	if err := atomicfile.WriteFile(keyPath, pki.EncodePrivateKey(key), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := atomicfile.WriteFile(crtPath, pki.EncodeCert(leaf), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	c.appendInventory(leaf)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw, c.crt.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

// coversAllNames reports whether leaf is valid for every requested name (DNS or
// IP SAN), so a reused server leaf is only served when it still matches.
func coversAllNames(leaf *x509.Certificate, names []string) bool {
	for _, n := range names {
		if leaf.VerifyHostname(n) != nil {
			return false
		}
	}
	return true
}

// keyMatchesLeaf reports whether key is the private key for leaf's public key,
// so a mismatched (e.g. crash-torn) cert/key pair on disk is never reused.
func keyMatchesLeaf(key *rsa.PrivateKey, leaf *x509.Certificate) bool {
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	return ok && pub.Equal(&key.PublicKey)
}
