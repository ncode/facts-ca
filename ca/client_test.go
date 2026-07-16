package ca

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewClientDefaultsBaseURLAndKeepsHTTPClient(t *testing.T) {
	hc := &http.Client{}
	c := NewClient("ca.example.com", hc)
	if c.hc != hc {
		t.Fatal("NewClient replaced caller-supplied HTTP client")
	}
	if c.base != "https://ca.example.com:8140/puppet-ca/v1" {
		t.Fatalf("base = %q", c.base)
	}

	c = NewClient("https://ca.example.com:18140", hc)
	if c.base != "https://ca.example.com:18140/puppet-ca/v1" {
		t.Fatalf("base with scheme = %q", c.base)
	}
}

func TestClientStatusesAndStatusGET(t *testing.T) {
	var got []string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Accept") != "text/plain" {
			t.Fatalf("Accept = %q, want text/plain", r.Header.Get("Accept"))
		}
		got = append(got, r.Method+" "+r.URL.EscapedPath())
		body := `{"name":"node","state":"signed","fingerprint":"fp","fingerprints":{},"subject_alt_names":[],"dns_alt_names":[],"authorization_extensions":{}}`
		if strings.Contains(r.URL.EscapedPath(), "certificate_statuses") {
			body = "[" + body + "]"
		}
		return clientTestResponse(http.StatusOK, body), nil
	})}
	c := NewClient("https://ca.example.com", hc)

	list, err := c.Statuses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "node" || list[0].State != StateSigned {
		t.Fatalf("Statuses = %+v", list)
	}
	st, err := c.Status(context.Background(), "node/one")
	if err != nil {
		t.Fatal(err)
	}
	if st.Name != "node" {
		t.Fatalf("Status = %+v", st)
	}
	want := []string{
		"GET /puppet-ca/v1/certificate_statuses/all",
		"GET /puppet-ca/v1/certificate_status/node%2Fone",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestClientGETOversizeResponse(t *testing.T) {
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return clientTestResponse(http.StatusOK, strings.Repeat("x", maxClientResponseBytes+1)), nil
	})}
	_, err := NewClient("https://ca.example.com", hc).Statuses(context.Background())
	if err == nil || !strings.Contains(err.Error(), "response body exceeds") {
		t.Fatalf("oversize err = %v", err)
	}
}

func TestClientSignAndRevokePUTWire(t *testing.T) {
	var got []string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, r.Method+" "+r.URL.EscapedPath()+" "+r.Header.Get("Content-Type")+" "+string(body))
		if len(got) == 1 {
			return clientTestResponse(http.StatusNoContent, ""), nil
		}
		return clientTestResponse(http.StatusOK, ""), nil
	})}
	c := NewClient("https://ca.example.com", hc)
	if err := c.Sign(context.Background(), "node one"); err != nil {
		t.Fatal(err)
	}
	if err := c.Revoke(context.Background(), "node/one"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`PUT /puppet-ca/v1/certificate_status/node%20one application/json {"desired_state":"signed"}`,
		`PUT /puppet-ca/v1/certificate_status/node%2Fone application/json {"desired_state":"revoked"}`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestClientStateChangeErrorText(t *testing.T) {
	hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return clientTestResponse(http.StatusConflict, "nope"), nil
	})}
	err := NewClient("https://ca.example.com", hc).Sign(context.Background(), "node")
	if err == nil || err.Error() != "server returned 409" {
		t.Fatalf("err = %v, want server returned 409", err)
	}
}

func TestClientDeleteOperations(t *testing.T) {
	var got []string
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		got = append(got, r.Method+" "+r.URL.EscapedPath())
		if len(got) == 1 {
			return clientTestResponse(http.StatusNoContent, ""), nil
		}
		return clientTestResponse(http.StatusOK, ""), nil
	})}
	c := NewClient("https://ca.example.com", hc)
	if err := c.Clean(context.Background(), "node/one"); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteRequest(context.Background(), "node two"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"DELETE /puppet-ca/v1/certificate_status/node%2Fone",
		"DELETE /puppet-ca/v1/certificate_request/node%20two",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests = %v, want %v", got, want)
	}
}

func TestClientCleanResponseCodes(t *testing.T) {
	tests := []struct {
		code    int
		wantErr string
	}{
		{http.StatusOK, ""},
		{http.StatusNoContent, ""},
		{http.StatusNotFound, "server returned 404"},
		{http.StatusInternalServerError, "server returned 500"},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.code), func(t *testing.T) {
			hc := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return clientTestResponse(tt.code, "ignored"), nil
			})}
			err := NewClient("https://ca.example.com", hc).Clean(t.Context(), "node")
			if tt.wantErr == "" && err != nil {
				t.Fatalf("Clean: %v", err)
			}
			if tt.wantErr != "" && (err == nil || err.Error() != tt.wantErr) {
				t.Fatalf("Clean error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestClientAdminOperationsThroughHandler(t *testing.T) {
	ca := newTestCA(t, Options{})
	if code := submit(t, ca, "pending.node", csrPEM(t, "pending.node", nil)); code != http.StatusOK {
		t.Fatalf("submit pending.node = %d", code)
	}
	if code := submit(t, ca, "delete.node", csrPEM(t, "delete.node", nil)); code != http.StatusOK {
		t.Fatalf("submit delete.node = %d", code)
	}

	var seen []clientRequest
	client := NewClient("https://ca.example.test", &http.Client{
		Transport: handlerTransport{h: ca.Handler(), cert: ca.Cert(), seen: &seen},
	})
	ctx := context.Background()
	if err := client.Sign(ctx, "pending.node"); err != nil {
		t.Fatal(err)
	}
	st, err := client.Status(ctx, "pending.node")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateSigned {
		t.Fatalf("state after Sign = %q, want signed", st.State)
	}
	if err := client.Revoke(ctx, "pending.node"); err != nil {
		t.Fatal(err)
	}
	list, err := client.Statuses(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("Statuses len = %d, want 2: %+v", len(list), list)
	}
	if err := client.DeleteRequest(ctx, "delete.node"); err != nil {
		t.Fatal(err)
	}
	if err := client.Clean(ctx, "pending.node"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Status(ctx, "pending.node"); err == nil || !strings.Contains(err.Error(), "server returned 404: not found") {
		t.Fatalf("Status after Clean err = %v", err)
	}

	want := []clientRequest{
		{method: "PUT", path: "/puppet-ca/v1/certificate_status/pending.node", contentType: "application/json", body: `{"desired_state":"signed"}`},
		{method: "GET", path: "/puppet-ca/v1/certificate_status/pending.node", accept: "text/plain"},
		{method: "PUT", path: "/puppet-ca/v1/certificate_status/pending.node", contentType: "application/json", body: `{"desired_state":"revoked"}`},
		{method: "GET", path: "/puppet-ca/v1/certificate_statuses/all", accept: "text/plain"},
		{method: "DELETE", path: "/puppet-ca/v1/certificate_request/delete.node"},
		{method: "DELETE", path: "/puppet-ca/v1/certificate_status/pending.node"},
		{method: "GET", path: "/puppet-ca/v1/certificate_status/pending.node", accept: "text/plain"},
	}
	if strings.Join(formatClientRequests(seen), "\n") != strings.Join(formatClientRequests(want), "\n") {
		t.Fatalf("requests = %#v, want %#v", seen, want)
	}
}

func TestClientContextCancellation(t *testing.T) {
	started := make(chan struct{})
	hc := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		close(started)
		<-r.Context().Done()
		return nil, r.Context().Err()
	})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := NewClient("https://ca.example.com", hc).Statuses(ctx)
		done <- err
	}()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context canceled", err)
	}
}

type clientRequest struct {
	method      string
	path        string
	accept      string
	contentType string
	body        string
}

type handlerTransport struct {
	h    http.Handler
	cert *x509.Certificate
	seen *[]clientRequest
}

func (rt handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
	}
	*rt.seen = append(*rt.seen, clientRequest{
		method:      r.Method,
		path:        r.URL.EscapedPath(),
		accept:      r.Header.Get("Accept"),
		contentType: r.Header.Get("Content-Type"),
		body:        string(body),
	})
	req := r.Clone(r.Context())
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.RequestURI = ""
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{rt.cert}}}
	rr := httptest.NewRecorder()
	rt.h.ServeHTTP(rr, req)
	return rr.Result(), nil
}

func formatClientRequests(reqs []clientRequest) []string {
	out := make([]string, len(reqs))
	for i, r := range reqs {
		out[i] = r.method + " " + r.path + " " + r.accept + " " + r.contentType + " " + r.body
	}
	return out
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func clientTestResponse(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}
