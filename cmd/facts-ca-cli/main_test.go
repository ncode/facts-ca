package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ncode/facts-ca/agent"
	capkg "github.com/ncode/facts-ca/ca"
	"github.com/ncode/facts-ca/internal/capi"
	"github.com/ncode/facts-ca/internal/ssldir"
	"github.com/ncode/facts-ca/pki"
)

func TestResolveCommonDefaultsPortAndDiscoversCertname(t *testing.T) {
	dir := t.TempDir()
	certs := filepath.Join(dir, "certs")
	if err := os.MkdirAll(certs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certs, "ca.pem"), []byte("ca"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certs, "node1.pem"), []byte("cert"), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := resolveCommon(map[string]string{"server": "ca.example.com", "ssldir": dir})
	if err != nil {
		t.Fatal(err)
	}
	if c.server != "ca.example.com:8140" || c.host != "ca.example.com" || c.certname != "node1" || c.dir != dir {
		t.Fatalf("resolved common = %+v", c)
	}
}

func TestParseCommonAndCollectExtensions(t *testing.T) {
	attrs := filepath.Join(t.TempDir(), "csr_attributes.yaml")
	if err := os.WriteFile(attrs, []byte("extension_requests:\n  pp_role: file\n  pp_environment: prod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--server", "ca:8140",
		"--onetime",
		"--csr-attributes", attrs,
		"--ext", "pp_role=flag",
		"--ext=pp_uuid=123",
		"pos",
	}
	opts, pos, err := parseCommon(args, flagSet(append(commonFlags,
		"waitforcert", "onetime", "dns-alt-names", "keylength", "ext", "csr-attributes")...))
	if err != nil {
		t.Fatal(err)
	}
	if opts["server"] != "ca:8140" || opts["onetime"] != "true" || opts["csr-attributes"] != attrs {
		t.Fatalf("opts = %v", opts)
	}
	if !slices.Equal(pos, []string{"pos"}) {
		t.Fatalf("positional = %v", pos)
	}

	ext, err := collectExtensions(opts, args)
	if err != nil {
		t.Fatal(err)
	}
	if ext["pp_role"] != "flag" || ext["pp_environment"] != "prod" || ext["pp_uuid"] != "123" {
		t.Fatalf("extensions = %v", ext)
	}
}

func TestBootstrapCAAdminAndMTLSCommands(t *testing.T) {
	server := cliCAServer(t, true, true)
	dir := t.TempDir()
	attrs := filepath.Join(t.TempDir(), "csr_attributes.yaml")
	if err := os.WriteFile(attrs, []byte("custom_attributes:\n  1.2.840.113549.1.9.7: secret\nextension_requests:\n  pp_environment: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	args := []string{
		"--server", server,
		"--certname", "client",
		"--ssldir", dir,
		"--onetime",
		"--keylength", "2048",
		"--csr-attributes", attrs,
		"--ext", "pp_role=admin",
	}
	out, err := captureStdout(t, func() error { return cmdBootstrap(args) })
	if err != nil {
		t.Fatalf("cmdBootstrap: %v", err)
	}
	wantStoredAt := "certificate issued; stored at " + ssldir.New(dir, "client").CertPath() + "\n"
	if !strings.Contains(out, wantStoredAt) {
		t.Fatalf("bootstrap stdout = %q, want contains %q", out, wantStoredAt)
	}
	if err := cmdBootstrap(args); err != nil {
		t.Fatalf("cmdBootstrap reuse: %v", err)
	}
	if err := cmdCA([]string{"--server", server, "--ssldir", dir, "list"}); err != nil {
		t.Fatalf("cmdCA list: %v", err)
	}

	serverID, err := agent.Enroll(context.Background(), agent.Config{
		Server: server, Certname: "svc", KeyBits: 2048,
		DNSAltNames: []string{"127.0.0.1"}, TrustOnFirstUse: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := serverID.Listener("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svc := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})}
	go func() { _ = svc.Serve(ln) }()
	t.Cleanup(func() { _ = svc.Close() })

	if err := cmdMTLS([]string{"--server", server, "--ssldir", dir, "--url", "https://" + ln.Addr().String() + "/"}); err != nil {
		t.Fatalf("cmdMTLS: %v", err)
	}
	if err := cmdCA([]string{"--server", server, "--ssldir", dir, "revoke", "client"}); err != nil {
		t.Fatalf("cmdCA revoke: %v", err)
	}
	if err := cmdCA([]string{"--server", server, "--ssldir", dir, "sign"}); err == nil {
		t.Fatal("cmdCA sign without name should fail")
	}
	if err := cmdCA([]string{"--server", server, "--ssldir", dir, "bogus"}); err == nil {
		t.Fatal("cmdCA unknown subcommand succeeded")
	}
}

func TestCAAdminHTTPClientKeepsFrozenBareTransport(t *testing.T) {
	server := cliCAServer(t, true, true)
	id, err := agent.Enroll(context.Background(), agent.Config{
		Server: server, Certname: "admin-client", KeyBits: 2048, TrustOnFirstUse: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hc := caAdminHTTPClient(id, "127.0.0.1")
	if hc.Timeout != 30*time.Second {
		t.Fatalf("timeout = %s, want 30s", hc.Timeout)
	}
	tr, ok := hc.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", hc.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("ca admin transport unexpectedly enables proxy support")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.ServerName != "127.0.0.1" {
		t.Fatalf("TLS config = %#v", tr.TLSClientConfig)
	}
}

func TestCmdCAOutputFormatting(t *testing.T) {
	c, err := capkg.Init(capkg.Options{Dir: t.TempDir(), CAName: "test-ca", Hostnames: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeCLIIdentity(t, c, dir, "admin")
	submitCLIRequest(t, c, "target")
	server := serveCLICA(t, c)

	out, err := captureStdout(t, func() error {
		return cmdCA([]string{"--server", server, "--certname", "admin", "--ssldir", dir, "sign", "target"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if out != "target: signed\n" {
		t.Fatalf("sign stdout = %q", out)
	}
	out, err = captureStdout(t, func() error {
		return cmdCA([]string{"--server", server, "--certname", "admin", "--ssldir", dir, "list"})
	})
	if err != nil {
		t.Fatal(err)
	}
	wantRow := fmt.Sprintf("%-40s %-10s ", "target", "signed")
	if !strings.Contains(out, wantRow) {
		t.Fatalf("list stdout = %q, want row prefix %q", out, wantRow)
	}
	out, err = captureStdout(t, func() error {
		return cmdCA([]string{"--server", server, "--certname", "admin", "--ssldir", dir, "revoke", "target"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if out != "target: revoked\n" {
		t.Fatalf("revoke stdout = %q", out)
	}
}

func TestCLIMainExitCodes(t *testing.T) {
	if mode := os.Getenv("FACTS_CA_CLI_EXIT_TEST"); mode != "" {
		switch mode {
		case "usage":
			os.Args = []string{"facts-ca-cli"}
		case "error":
			os.Args = []string{"facts-ca-cli", "mtls", "--server", "ca"}
		}
		main()
		return
	}
	tests := []struct {
		name       string
		wantCode   int
		wantStderr string
	}{
		{"usage", 2, "facts-ca-cli"},
		{"error", 1, "error: --url https://host/path is required\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=TestCLIMainExitCodes")
			cmd.Env = append(os.Environ(), "FACTS_CA_CLI_EXIT_TEST="+tt.name)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			exit, ok := err.(*exec.ExitError)
			if !ok {
				t.Fatalf("err = %v, want exit %d", err, tt.wantCode)
			}
			if exit.ExitCode() != tt.wantCode {
				t.Fatalf("exit = %d, want %d", exit.ExitCode(), tt.wantCode)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Fatalf("stderr = %q, want contains %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestCommandErrorPaths(t *testing.T) {
	if _, err := resolveCommon(map[string]string{}); err == nil {
		t.Fatal("resolveCommon without server succeeded")
	}
	if _, err := resolveCommon(map[string]string{"server": "ca", "certname": "../bad"}); err == nil {
		t.Fatal("resolveCommon with invalid certname succeeded")
	}
	if err := cmdBootstrap([]string{"--server", "ca", "--certname", "node1", "--keylength", "1024"}); err == nil {
		t.Fatal("cmdBootstrap accepted weak keylength")
	}
	if err := cmdBootstrap([]string{"--server", "ca", "--certname", "node1", "--csr-attributes", filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Fatal("cmdBootstrap accepted missing csr_attributes")
	}
	if err := cmdMTLS([]string{"--server", "ca"}); err == nil {
		t.Fatal("cmdMTLS without url succeeded")
	}
	if err := cmdMTLS([]string{"--server", "ca", "--url", "https://127.0.0.1/"}); err == nil {
		t.Fatal("cmdMTLS without bootstrapped identity succeeded")
	}
	if err := cmdCA(nil); err == nil {
		t.Fatal("cmdCA without subcommand succeeded")
	}
}

func TestCLIMainVersion(t *testing.T) {
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	os.Args = []string{"facts-ca-cli", "version"}
	main()
}

func TestCLIMainDispatchSuccess(t *testing.T) {
	server := cliCAServer(t, true, true)
	dir := t.TempDir()
	runMain(t, "facts-ca-cli", "bootstrap", "--server", server, "--certname", "main-client", "--ssldir", dir, "--onetime", "--keylength", "2048")
	runMain(t, "facts-ca-cli", "ca", "--server", server, "--ssldir", dir, "list")

	serverID, err := agent.Enroll(context.Background(), agent.Config{
		Server: server, Certname: "main-svc", KeyBits: 2048,
		DNSAltNames: []string{"127.0.0.1"}, TrustOnFirstUse: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := serverID.Listener("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svc := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	})}
	go func() { _ = svc.Serve(ln) }()
	t.Cleanup(func() { _ = svc.Close() })
	runMain(t, "facts-ca-cli", "mtls", "--server", server, "--ssldir", dir, "--url", "https://"+ln.Addr().String()+"/")
}

func TestParseCommonRejectsUnknownFlag(t *testing.T) {
	if _, _, err := parseCommon([]string{"--nope", "x"}, flagSet(commonFlags...)); err == nil {
		t.Fatal("unknown flag accepted")
	}
	if _, _, err := parseCommon([]string{"--server", "h"}, flagSet(commonFlags...)); err != nil {
		t.Fatalf("known flag rejected: %v", err)
	}
}

func TestSmallCLIUtils(t *testing.T) {
	if got := splitComma(" a, ,b,, c "); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("splitComma = %v", got)
	}
	if v, err := atoiOr("42", 7); v != 42 || err != nil {
		t.Fatalf("atoiOr(42) = %d, %v", v, err)
	}
	if v, err := atoiOr("", 7); v != 7 || err != nil {
		t.Fatalf("atoiOr(empty) = %d, %v, want default", v, err)
	}
	if _, err := atoiOr("bad", 7); err == nil {
		t.Fatal("atoiOr should error on non-empty unparsable input")
	}
	if v, err := durationOr("2s", time.Minute); v != 2*time.Second || err != nil {
		t.Fatalf("durationOr(2s) = %v, %v", v, err)
	}
	if v, err := durationOr("", time.Minute); v != time.Minute || err != nil {
		t.Fatalf("durationOr(empty) = %v, %v, want default", v, err)
	}
	if _, err := durationOr("bad", time.Minute); err == nil {
		t.Fatal("durationOr should error on non-empty unparsable input")
	}
	if got := joinKeys(map[string]string{"b": "", "a": ""}); got != "a, b" {
		t.Fatalf("joinKeys = %q", got)
	}
}

func runMain(t *testing.T, args ...string) {
	t.Helper()
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = args
	main()
}

func cliCAServer(t *testing.T, autosign, allowSAN bool) string {
	t.Helper()
	c, err := capkg.Init(capkg.Options{
		Dir:         t.TempDir(),
		CAName:      "test-ca",
		Hostnames:   []string{"127.0.0.1"},
		AutosignAll: autosign,
		AllowAltSAN: allowSAN,
	})
	if err != nil {
		t.Fatal(err)
	}
	return serveCLICA(t, c)
}

func serveCLICA(t *testing.T, c *capkg.CA) string {
	t.Helper()
	cfg, err := c.ServerTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: c.Handler()}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func writeCLIIdentity(t *testing.T, c *capkg.CA, dir, name string) {
	t.Helper()
	key := submitCLIRequest(t, c, name)
	if err := c.Sign(name, pki.SignOpts{}); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, capi.Base+"/certificate/"+name, nil)
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET certificate/%s = %d: %s", name, rr.Code, rr.Body.String())
	}
	ssl := ssldir.New(dir, name)
	if err := ssl.Ensure(); err != nil {
		t.Fatal(err)
	}
	pub, err := pki.EncodePublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	writes := []func() error{
		func() error { return ssl.WriteCACert(c.CACertPEM()) },
		func() error { return ssl.WriteCert(rr.Body.Bytes()) },
		func() error { return ssl.WriteCSR(nil) },
		func() error { return ssl.WriteCRL(nil) },
		func() error { return os.WriteFile(ssl.PrivateKeyPath(), pki.EncodePrivateKey(key), 0o600) },
		func() error { return os.WriteFile(ssl.PublicKeyPath(), pub, 0o644) },
	}
	for _, write := range writes {
		if err := write(); err != nil {
			t.Fatal(err)
		}
	}
}

func submitCLIRequest(t *testing.T, c *capkg.CA, name string) *rsa.PrivateKey {
	t.Helper()
	key, err := pki.GenerateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateCSR(key, name, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, capi.Base+"/certificate_request/"+name, bytes.NewReader(csr))
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT certificate_request/%s = %d: %s", name, rr.Code, rr.Body.String())
	}
	return key
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	callErr := fn()
	_ = w.Close()
	os.Stdout = old
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), callErr
}
