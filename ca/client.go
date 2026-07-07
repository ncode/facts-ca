package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/ncode/facts-ca/internal/capi"
)

// Client administers a remote Puppet-compatible CA over the CA v1 HTTP API.
// The server-side admin routes authorize any CA-signed client certificate, so
// callers should pass an enrolled identity's mTLS *http.Client to NewClient.
type Client struct {
	base string
	hc   *http.Client
}

// NewClient returns a remote CA admin client. server may be host[:port] or a
// URL; a missing port defaults to Puppet's 8140.
func NewClient(server string, hc *http.Client) *Client {
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{base: clientBase(server), hc: hc}
}

func clientBase(server string) string {
	if strings.Contains(server, "://") {
		u, err := url.Parse(server)
		if err == nil {
			if _, _, err := net.SplitHostPort(u.Host); err != nil {
				u.Host = net.JoinHostPort(u.Hostname(), "8140")
			}
			u.Path = strings.TrimRight(u.Path, "/") + capi.Base
			u.RawQuery = ""
			u.Fragment = ""
			return strings.TrimRight(u.String(), "/")
		}
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "8140")
	}
	return "https://" + server + capi.Base
}

// Statuses lists all certificate statuses from the remote CA.
func (c *Client) Statuses(ctx context.Context) ([]Status, error) {
	var list []Status
	if err := c.getJSON(ctx, "/certificate_statuses/all", &list); err != nil {
		return nil, err
	}
	return list, nil
}

// Status returns one certificate status from the remote CA.
func (c *Client) Status(ctx context.Context, name string) (Status, error) {
	var st Status
	if err := c.getJSON(ctx, "/certificate_status/"+url.PathEscape(name), &st); err != nil {
		return Status{}, err
	}
	return st, nil
}

// Sign asks the remote CA to sign a pending CSR.
func (c *Client) Sign(ctx context.Context, name string) error {
	return c.putState(ctx, name, StateSigned)
}

// Revoke asks the remote CA to revoke a signed certificate.
func (c *Client) Revoke(ctx context.Context, name string) error {
	return c.putState(ctx, name, StateRevoked)
}

// Clean asks the remote CA to delete a certificate_status. The facts-ca server
// revokes a signed certificate before deleting it, matching puppetserver clean.
func (c *Client) Clean(ctx context.Context, name string) error {
	return c.delete(ctx, "/certificate_status/"+url.PathEscape(name))
}

// DeleteRequest asks the remote CA to delete a pending CSR.
func (c *Client) DeleteRequest(ctx context.Context, name string) error {
	return c.delete(ctx, "/certificate_request/"+url.PathEscape(name))
}

func (c *Client) putState(ctx context.Context, name, state string) error {
	body, err := json.Marshal(DesiredState{DesiredState: state})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/certificate_status/"+url.PathEscape(name), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	_, code, err := c.do(req)
	if err != nil {
		return err
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		return fmt.Errorf("server returned %d", code)
	}
	return nil
}

func (c *Client) delete(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.base+path, nil)
	if err != nil {
		return err
	}
	_, code, err := c.do(req)
	if err != nil {
		return err
	}
	if code != http.StatusNoContent && code != http.StatusOK {
		return fmt.Errorf("server returned %d", code)
	}
	return nil
}

func (c *Client) getJSON(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", capi.PEMContentType)
	body, code, err := c.do(req)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("server returned %d: %s", code, body)
	}
	return json.Unmarshal(body, v)
}

const maxClientResponseBytes = 4 << 20

func (c *Client) do(req *http.Request) ([]byte, int, error) {
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxClientResponseBytes+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if len(body) > maxClientResponseBytes {
		return nil, resp.StatusCode, fmt.Errorf("response body exceeds %d bytes", maxClientResponseBytes)
	}
	return body, resp.StatusCode, nil
}
