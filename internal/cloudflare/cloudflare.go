// Package cloudflare is the small slice of the Cloudflare DNS API the updater needs: find the A records of one name, create one, change one.
//
// The token is held in the client and sent only as the Authorization header to the configured API base. It never appears in an error: an
// error carries the HTTP status and Cloudflare's numeric error codes, not the response body, so a body that echoed a credential could not reach a log.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxBody bounds a response read: a page of one name's records is far smaller.
const maxBody = 1 << 20

// Record is one DNS record as the updater cares about it.
type Record struct {
	// ID is Cloudflare's identifier, empty before the record exists.
	ID string `json:"id,omitempty"`
	// Type is "A" for every record this package handles.
	Type string `json:"type"`
	// Name is the fully qualified record name.
	Name string `json:"name"`
	// Content is the IPv4 address.
	Content string `json:"content"`
	// Proxied is false for a DNS-only record, which is what the Radicle seed needs (the proxy does not carry its protocol).
	Proxied bool `json:"proxied"`
	// TTL is the time to live in seconds.
	TTL int `json:"ttl"`
	// Comment is the dashboard note (not published in DNS).
	Comment string `json:"comment,omitempty"`
}

// Client talks to the API for one zone.
type Client struct {
	base, token, zone string
	hc                *http.Client
}

// New returns a client for the zone. base has no trailing slash requirement.
func New(hc *http.Client, base, token, zone string) *Client {
	return &Client{base: strings.TrimRight(base, "/"), token: token, zone: zone, hc: hc}
}

// APIError is a refused request: the status and Cloudflare's error codes, never the body.
type APIError struct {
	// Status is the HTTP status code.
	Status int
	// Codes are the numeric codes from the response's `errors` array.
	Codes []int
}

// Error implements error without any response text.
func (e *APIError) Error() string {
	return fmt.Sprintf("cloudflare refused the request (status %d, codes %v)", e.Status, e.Codes)
}

// envelope is Cloudflare's response wrapper.
type envelope struct {
	Success bool `json:"success"`
	Errors  []struct {
		Code int `json:"code"`
	} `json:"errors"`
	Result json.RawMessage `json:"result"`
}

// ListA returns the A records whose name is exactly name.
func (c *Client) ListA(ctx context.Context, name string) ([]Record, error) {
	q := url.Values{"type": {"A"}, "name": {name}}
	raw, err := c.do(ctx, http.MethodGet, "/dns_records?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var recs []Record
	if err := json.Unmarshal(raw, &recs); err != nil {
		return nil, errors.New("cloudflare answered with an unreadable record list")
	}
	return recs, nil
}

// Create adds a DNS-only A record.
func (c *Client) Create(ctx context.Context, r Record) error {
	r.Type, r.Proxied = "A", false
	_, err := c.do(ctx, http.MethodPost, "/dns_records", r)
	return err
}

// Update sets the content, TTL and DNS-only state of an existing record, leaving its name and type alone.
func (c *Client) Update(ctx context.Context, id string, content string, ttl int) error {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return errors.New("the record id is not usable")
	}
	body := map[string]any{"content": content, "ttl": ttl, "proxied": false}
	_, err := c.do(ctx, http.MethodPatch, "/dns_records/"+id, body)
	return err
}

// do sends one request inside the zone and returns the envelope's result.
func (c *Client) do(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, errors.New("the request body cannot be encoded")
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/zones/"+c.zone+path, rd)
	if err != nil {
		return nil, errors.New("the request cannot be built")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// The transport's error text can hold the URL; the URL holds no secret, but keep every message fixed anyway.
		return nil, errors.New("cloudflare did not answer")
	}
	defer func() { _ = resp.Body.Close() }()
	var env envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(&env); err != nil && resp.StatusCode < 300 {
		return nil, errors.New("cloudflare answered with an unreadable body")
	}
	if resp.StatusCode >= 300 || !env.Success {
		e := &APIError{Status: resp.StatusCode}
		for _, x := range env.Errors {
			e.Codes = append(e.Codes, x.Code)
		}
		return nil, e
	}
	return env.Result, nil
}
