package ssldir

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestLoadOrCreateKeyReadErrorDoesNotRegenerate proves a read failure other than
// "not found" surfaces an error instead of silently generating a new key over an
// existing (but unreadable) one.
func TestLoadOrCreateKeyReadErrorDoesNotRegenerate(t *testing.T) {
	dir := t.TempDir()
	ssl := New(dir, "node1")
	if err := ssl.Ensure(); err != nil {
		t.Fatal(err)
	}
	// Make the private key path a directory: os.ReadFile returns a non-NotExist
	// error, which must not trigger regeneration.
	if err := os.MkdirAll(ssl.PrivateKeyPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ssl.LoadOrCreateKey(2048); err == nil {
		t.Fatal("LoadOrCreateKey regenerated the key on a non-NotExist read error")
	}
}

func TestLoadOrCreateKeyCreatesLayoutAndReusesKey(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "private_keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	ssl := New(dir, "node1")

	key, err := ssl.LoadOrCreateKey(2048)
	if err != nil {
		t.Fatalf("LoadOrCreateKey on fresh dir: %v", err)
	}
	if !fileExists(t, ssl.PrivateKeyPath()) || !fileExists(t, ssl.PublicKeyPath()) {
		t.Fatalf("expected private and public keys in %s", dir)
	}
	if runtime.GOOS != "windows" {
		mode := fileMode(t, filepath.Join(dir, "private_keys"))
		if mode != 0o700 {
			t.Fatalf("private_keys mode = %o, want 700", mode)
		}
		if mode := fileMode(t, ssl.PrivateKeyPath()); mode != 0o600 {
			t.Fatalf("private key mode = %o, want 600", mode)
		}
		if mode := fileMode(t, ssl.PublicKeyPath()); mode != 0o644 {
			t.Fatalf("public key mode = %o, want 644", mode)
		}
	}

	again, err := ssl.LoadOrCreateKey(2048)
	if err != nil {
		t.Fatalf("LoadOrCreateKey reuse: %v", err)
	}
	if again.N.Cmp(key.N) != 0 || again.E != key.E {
		t.Fatal("LoadOrCreateKey generated a new key instead of reusing the stored one")
	}
}

func TestPathsAndPEMWriters(t *testing.T) {
	dir := t.TempDir()
	ssl := New(dir, "node1")
	if !strings.HasSuffix(ssl.PrivateKeyPath(), filepath.Join("private_keys", "node1.pem")) {
		t.Fatalf("PrivateKeyPath = %s", ssl.PrivateKeyPath())
	}
	if !strings.HasSuffix(ssl.PublicKeyPath(), filepath.Join("public_keys", "node1.pem")) {
		t.Fatalf("PublicKeyPath = %s", ssl.PublicKeyPath())
	}
	if !strings.HasSuffix(ssl.CSRPath(), filepath.Join("certificate_requests", "node1.pem")) {
		t.Fatalf("CSRPath = %s", ssl.CSRPath())
	}
	if ssl.HasCert() || ssl.HasKey() {
		t.Fatal("fresh ssldir should not report cert or key")
	}

	if err := ssl.Ensure(); err != nil {
		t.Fatal(err)
	}
	writes := []struct {
		name string
		path string
		fn   func([]byte) error
		read func() ([]byte, error)
		data []byte
	}{
		{"csr", ssl.CSRPath(), ssl.WriteCSR, nil, []byte("csr")},
		{"cert", ssl.CertPath(), ssl.WriteCert, ssl.ReadCert, []byte("cert")},
		{"ca", ssl.CACertPath(), ssl.WriteCACert, ssl.ReadCACert, []byte("ca")},
		{"crl", ssl.CRLPath(), ssl.WriteCRL, ssl.ReadCRL, []byte("crl")},
	}
	for _, tt := range writes {
		if err := tt.fn(tt.data); err != nil {
			t.Fatalf("Write%s: %v", tt.name, err)
		}
		got, err := os.ReadFile(tt.path)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(tt.data) {
			t.Fatalf("%s contents = %q, want %q", tt.path, got, tt.data)
		}
		if tt.read != nil {
			got, err := tt.read()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(tt.data) {
				t.Fatalf("Read%s = %q, want %q", tt.name, got, tt.data)
			}
		}
	}
	if !ssl.HasCert() {
		t.Fatal("HasCert stayed false after WriteCert")
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{ssl.CSRPath(), ssl.CertPath(), ssl.CACertPath(), ssl.CRLPath()} {
			if mode := fileMode(t, path); mode != 0o644 {
				t.Fatalf("%s mode = %o, want 644", path, mode)
			}
		}
	}

	missing := New(t.TempDir(), "missing")
	for name, read := range map[string]func() ([]byte, error){
		"cert":        missing.ReadCert,
		"private key": missing.ReadPrivateKey,
		"ca cert":     missing.ReadCACert,
		"crl":         missing.ReadCRL,
	} {
		if _, err := read(); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("missing %s err = %v, want os.ErrNotExist", name, err)
		}
	}
}

func TestDiscoverCertnameRequiresExactlyOneLeaf(t *testing.T) {
	dir := t.TempDir()
	if got := DiscoverCertname(dir); got != "" {
		t.Fatalf("discover missing certs = %q, want empty", got)
	}
	certs := filepath.Join(dir, "certs")
	if err := os.MkdirAll(filepath.Join(certs, "subdir.pem"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ca.pem", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(certs, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := DiscoverCertname(dir); got != "" {
		t.Fatalf("discover with only CA/non-PEM/dir = %q, want empty", got)
	}
	if err := os.WriteFile(filepath.Join(certs, "node1.pem"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverCertname(dir); got != "node1" {
		t.Fatalf("discover single leaf = %q, want node1", got)
	}
	if err := os.WriteFile(filepath.Join(certs, "node2.pem"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverCertname(dir); got != "" {
		t.Fatalf("discover ambiguous leaves = %q, want empty", got)
	}
}

func fileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Stat(path)
	return err == nil
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}
