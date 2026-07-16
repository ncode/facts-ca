package main

import (
	"bytes"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	capkg "github.com/ncode/facts-ca/ca"
	"github.com/ncode/facts-ca/internal/capi"
	"github.com/ncode/facts-ca/pki"
)

func TestParseServeConfigRejectsBadArgsAndHandlesHelp(t *testing.T) {
	if _, err := parseServeConfig([]string{"-cadir", t.TempDir(), "leftover"}); err == nil {
		t.Fatal("unexpected positional arg accepted")
	}
	if _, err := parseServeConfig([]string{"-nope"}); err == nil {
		t.Fatal("unknown flag accepted")
	}
	if _, err := parseServeConfig([]string{"-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("help = %v, want flag.ErrHelp", err)
	}
}

func TestMainVersion(t *testing.T) {
	old := os.Args
	t.Cleanup(func() { os.Args = old })
	os.Args = []string{"facts-ca-server", "version"}
	main()
}

func TestAdminMainOfflineFlow(t *testing.T) {
	dir := t.TempDir()
	c, err := capkg.Init(capkg.Options{Dir: dir, CAName: "test-ca"})
	if err != nil {
		t.Fatal(err)
	}
	submitCSR(t, c, "node1")

	old := os.Args
	t.Cleanup(func() { os.Args = old })
	os.Args = []string{"facts-ca-server", "sign", "-cadir", dir, "node1"}
	main()

	reopened, err := capkg.Open(capkg.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if st, err := reopened.Status("node1"); err != nil || st.State != capkg.StateSigned {
		t.Fatalf("status after sign = %+v, %v", st, err)
	}

	adminMain("list", []string{"-cadir", dir})
	adminMain("revoke", []string{"-cadir", dir, "node1"})
	if st, err := reopened.Status("node1"); err != nil || st.State != capkg.StateRevoked {
		t.Fatalf("status after revoke = %+v, %v", st, err)
	}
	adminMain("clean", []string{"-cadir", dir, "node1"})
	if _, err := reopened.Status("node1"); err == nil {
		t.Fatal("status after clean succeeded, want not found")
	}
}

func TestCleanCommandContract(t *testing.T) {
	if os.Getenv("FACTS_CA_SERVER_CLEAN_HELPER") != "" {
		os.Args = []string{
			"facts-ca-server", "clean",
			"-cadir", os.Getenv("FACTS_CA_SERVER_CLEAN_DIR"),
			os.Getenv("FACTS_CA_SERVER_CLEAN_NAME"),
		}
		main()
		os.Exit(0)
	}

	tests := []struct {
		name       string
		certname   string
		wantExit   int
		wantStdout string
		wantStderr string
	}{
		{"success", "node", 0, "node: cleaned\n", ""},
		{"missing", "missing", 1, "", "clean missing: not found"},
		{"corrupt CRL", "broken", 1, "", "clean broken: revoke: corrupt CRL "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			c, err := capkg.Init(capkg.Options{Dir: dir, CAName: "test-ca"})
			if err != nil {
				t.Fatal(err)
			}
			if tt.name != "missing" {
				submitCSR(t, c, tt.certname)
				if err := c.Sign(tt.certname, pki.SignOpts{}); err != nil {
					t.Fatal(err)
				}
			}
			if tt.name == "corrupt CRL" {
				if err := os.WriteFile(filepath.Join(dir, "ca_crl.pem"), []byte("not a crl"), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			cmd := exec.Command(os.Args[0], "-test.run=^TestCleanCommandContract$")
			cmd.Env = append(os.Environ(),
				"FACTS_CA_SERVER_CLEAN_HELPER=1",
				"FACTS_CA_SERVER_CLEAN_DIR="+dir,
				"FACTS_CA_SERVER_CLEAN_NAME="+tt.certname,
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err = cmd.Run()
			gotExit := 0
			if err != nil {
				exit, ok := errors.AsType[*exec.ExitError](err)
				if !ok {
					t.Fatalf("run helper: %v", err)
				}
				gotExit = exit.ExitCode()
			}
			if gotExit != tt.wantExit {
				t.Fatalf("exit = %d, want %d; stderr=%q", gotExit, tt.wantExit, stderr.String())
			}
			if stdout.String() != tt.wantStdout {
				t.Fatalf("stdout = %q, want %q", stdout.String(), tt.wantStdout)
			}
			if tt.wantStderr == "" && stderr.Len() != 0 {
				t.Fatalf("stderr = %q, want empty", stderr.String())
			}
			if tt.wantStderr != "" && !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Fatalf("stderr = %q, want contains %q", stderr.String(), tt.wantStderr)
			}
			if tt.name == "corrupt CRL" {
				if !strings.Contains(stderr.String(), "ca_crl.pem: no PEM block") {
					t.Fatalf("stderr = %q, want CRL parse cause", stderr.String())
				}
				if _, err := os.Stat(filepath.Join(dir, "signed", tt.certname+".pem")); err != nil {
					t.Fatalf("signed certificate removed after failed clean: %v", err)
				}
			}
		})
	}
}

func TestServerSmallUtils(t *testing.T) {
	if got := splitComma(" a, ,b,, c "); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("splitComma = %v", got)
	}
	if defaultHostname() == "" {
		t.Fatal("defaultHostname returned empty string")
	}
}

func TestServeConfigPolicyFlags(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseServeConfig([]string{
		"-cadir", t.TempDir(),
		"-hostname", "ca.example.com",
		"-autosign",
		"-autosign-policy-executable", exe,
		"-autosign-policy-timeout", "2s",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ca.AutosignPolicyExecutable != exe {
		t.Fatalf("policy executable = %q, want %q", cfg.ca.AutosignPolicyExecutable, exe)
	}
	if cfg.ca.AutosignPolicyTimeout != 2*time.Second {
		t.Fatalf("policy timeout = %s, want 2s", cfg.ca.AutosignPolicyTimeout)
	}
}

func submitCSR(t *testing.T, c *capkg.CA, name string) {
	t.Helper()
	key, err := pki.GenerateKey(2048)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateCSR(key, name, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, capi.Base+"/certificate_request/"+name, bytes.NewReader(csr))
	rr := httptest.NewRecorder()
	c.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("submit CSR = %d: %s", rr.Code, rr.Body.String())
	}
}
