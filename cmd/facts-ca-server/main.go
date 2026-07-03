// facts-ca-server is a Go port of the Puppet CA service. It is a thin adapter
// over the ca package: it speaks the Puppet CA v1 HTTP API over mTLS so real
// Puppet agents (and facts-ca-cli) can bootstrap certificates against it, and
// offers offline list/sign/revoke/clean against the cadir.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/ncode/facts-ca/ca"
	"github.com/ncode/facts-ca/internal/version"
	"github.com/ncode/facts-ca/pki"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fmt.Println(version.Version)
			return
		case "sign", "revoke", "list", "clean":
			adminMain(os.Args[1], os.Args[2:])
			return
		default:
			// A bare word that isn't a known subcommand is a typo, not serve
			// flags — reject it instead of silently starting the server.
			if !strings.HasPrefix(os.Args[1], "-") {
				fatal("unknown subcommand %q (expected: sign, revoke, list, clean, version, or serve flags)", os.Args[1])
			}
		}
	}
	serveMain()
}

// adminMain implements the offline CA operations (`facts-ca-server sign NODE`,
// the equivalent of `puppetserver ca sign`), acting directly on the cadir.
func adminMain(action string, args []string) {
	fs := flag.NewFlagSet(action, flag.ExitOnError)
	cadir := fs.String("cadir", "./cadir", "CA state directory")
	ttl := fs.Duration("ttl", pki.DefaultCATTL, "lifetime of issued certificates (sign only)")
	_ = fs.Parse(args)

	c, err := ca.Open(ca.Options{Dir: *cadir, TTL: *ttl})
	if err != nil {
		fatal("open CA: %v", err)
	}
	switch action {
	case "list":
		if fs.NArg() != 0 {
			fatal("usage: facts-ca-server list (takes no certname)")
		}
		list, err := c.Statuses()
		if err != nil {
			fatal("list: %v", err)
		}
		for _, s := range list {
			fmt.Printf("%-40s %-10s %s\n", s.Name, s.State, s.Fingerprint)
		}
	case "sign", "revoke", "clean":
		if fs.NArg() != 1 {
			fatal("usage: facts-ca-server %s <certname>", action)
		}
		name := fs.Arg(0)
		switch action {
		case "sign":
			err = c.Sign(name, pki.SignOpts{})
		case "revoke":
			err = c.Revoke(name)
		case "clean":
			// A real revoke failure must abort the clean, not silently delete the
			// signed cert while leaving its serial off the CRL; only "not found"
			// (nothing to revoke) is ignored.
			if rerr := c.Revoke(name); rerr != nil && !errors.Is(rerr, ca.ErrNotFound) {
				fatal("clean %s: revoke: %v", name, rerr)
			}
			err = c.Clean(name)
		}
		if err != nil {
			fatal("%s %s: %v", action, name, err)
		}
		verb := map[string]string{"sign": "signed", "revoke": "revoked", "clean": "cleaned"}[action]
		fmt.Printf("%s: %s\n", name, verb)
	}
}

func serveMain() {
	cfg, err := parseServeConfig(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0) // -h/--help already printed usage; not an error
		}
		fatal("%v", err)
	}
	opts := cfg.ca

	c, err := ca.Open(opts)
	if ca.IsNotExist(err) {
		if !cfg.init {
			fatal("no CA at %s (pass -init to create one): %v", opts.Dir, err)
		}
		c, err = ca.Init(opts)
		if err != nil {
			fatal("init CA: %v", err)
		}
		name := opts.CAName
		if name == "" {
			name = opts.Hostnames[0]
		}
		slog.Info("initialized CA", "dir", opts.Dir, "name", name)
	} else if err != nil {
		fatal("open CA: %v", err)
	}

	slog.Info("facts-ca-server listening", "addr", cfg.listen, "autosign", opts.AutosignAll)
	if err := c.ListenAndServe(cfg.listen); err != nil {
		fatal("serve: %v", err)
	}
}

type serveConfig struct {
	listen string
	init   bool
	ca     ca.Options
}

func parseServeConfig(args []string) (serveConfig, error) {
	fs := flag.NewFlagSet("facts-ca-server", flag.ContinueOnError)
	// Suppress flag's own output so a parse error is printed once (by the caller)
	// rather than twice; on -h we restore stdout and print usage ourselves.
	fs.SetOutput(io.Discard)
	var (
		cadir         = fs.String("cadir", "./cadir", "CA state directory (puppetserver cadir layout)")
		listen        = fs.String("listen", ":8140", "HTTPS listen address (Puppet uses 8140)")
		hostname      = fs.String("hostname", defaultHostname(), "server FQDN(s), comma-separated, for its TLS cert")
		caName        = fs.String("ca-name", "", "CA subject name (default: first hostname)")
		doInit        = fs.Bool("init", false, "initialize the CA in -cadir if absent")
		autosign      = fs.Bool("autosign", false, "auto-sign every incoming CSR (insecure)")
		policyExe     = fs.String("autosign-policy-executable", "", "absolute executable path that approves autosigned CSRs")
		policyTimeout = fs.Duration("autosign-policy-timeout", 0, "autosign policy timeout (default 5s when policy is configured)")
		ttl           = fs.Duration("ttl", pki.DefaultCATTL, "lifetime of issued certificates")
		altSAN        = fs.Bool("allow-dns-alt-names", false, "honor subjectAltNames in agent CSRs (puppetserver default: off)")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(os.Stdout)
			fs.Usage() // explicit -h/--help: print usage to stdout, exit 0 upstream
		}
		return serveConfig{}, err
	}
	if fs.NArg() > 0 {
		return serveConfig{}, fmt.Errorf("unexpected argument %q (serve mode takes flags only)", fs.Arg(0))
	}

	hostnames := splitComma(*hostname)
	if len(hostnames) == 0 {
		return serveConfig{}, fmt.Errorf("-hostname must contain at least one non-empty hostname")
	}
	return serveConfig{
		listen: *listen,
		init:   *doInit,
		ca: ca.Options{
			Dir:                      *cadir,
			CAName:                   *caName,
			Hostnames:                hostnames,
			TTL:                      *ttl,
			AutosignAll:              *autosign,
			AllowAltSAN:              *altSAN,
			AutosignPolicyExecutable: *policyExe,
			AutosignPolicyTimeout:    *policyTimeout,
			Logger:                   slog.Default(),
		},
	}, nil
}

func splitComma(s string) []string {
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func defaultHostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "localhost"
	}
	return h
}

func fatal(format string, args ...any) {
	slog.Error(fmt.Sprintf(format, args...))
	os.Exit(1)
}
