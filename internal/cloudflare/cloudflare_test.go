// Tests for the Cloudflare client against a local server: the requests it sends and how it reports a refusal.
package cloudflare

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// secret is a stand-in token the tests look for in every error.
const secret = "tok-SECRET-value"

// captured is what the fake server saw.
type captured struct {
	method, path, query, auth, body string
}

// fake starts a server that records the request and answers with the given status and body.
func fake(t *testing.T, status int, body string) (*Client, *captured) {
	t.Helper()
	got := &captured{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = captured{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), string(b)}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return New(s.Client(), s.URL+"/", secret, "zone1"), got
}

// TestListA checks the request shape and the decoding.
func TestListA(t *testing.T) {
	c, got := fake(t, 200, `{"success":true,"errors":[],"result":[{"id":"r1","type":"A","name":"a.example.test","content":"198.51.100.7","proxied":false,"ttl":300}]}`)
	recs, err := c.ListA(context.Background(), "a.example.test")
	if err != nil || len(recs) != 1 || recs[0].ID != "r1" || recs[0].Content != "198.51.100.7" {
		t.Fatalf("got %+v, %v", recs, err)
	}
	if got.method != "GET" || got.path != "/zones/zone1/dns_records" || got.query != "name=a.example.test&type=A" || got.auth != "Bearer "+secret {
		t.Fatalf("unexpected request: %+v", got)
	}
}

// TestCreateAndUpdateAreDNSOnly checks that a write can never ask for the proxy.
func TestCreateAndUpdateAreDNSOnly(t *testing.T) {
	c, got := fake(t, 200, `{"success":true,"errors":[],"result":{}}`)
	if err := c.Create(context.Background(), Record{Name: "a.example.test", Content: "198.51.100.7", TTL: 300, Proxied: true}); err != nil {
		t.Fatal(err)
	}
	var sent Record
	if err := json.Unmarshal([]byte(got.body), &sent); err != nil || sent.Proxied || sent.Type != "A" || got.method != "POST" {
		t.Fatalf("create sent %+v (%v) via %s", sent, err, got.method)
	}
	if err := c.Update(context.Background(), "r1", "198.51.100.8", 300); err != nil {
		t.Fatal(err)
	}
	if got.method != "PATCH" || got.path != "/zones/zone1/dns_records/r1" || !strings.Contains(got.body, `"proxied":false`) || strings.Contains(got.body, `"name"`) {
		t.Fatalf("update sent %+v", got)
	}
}

// TestUpdateRefusesOddIDs checks that an id cannot rewrite the request path.
func TestUpdateRefusesOddIDs(t *testing.T) {
	c, _ := fake(t, 200, `{"success":true,"errors":[],"result":{}}`)
	for _, id := range []string{"", "a/b", "a?b", "a#b"} {
		if err := c.Update(context.Background(), id, "198.51.100.7", 300); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

// TestRefusalCarriesCodesNotBody checks the error shape, and that neither the token nor the body text reaches it.
func TestRefusalCarriesCodesNotBody(t *testing.T) {
	c, _ := fake(t, 403, `{"success":false,"errors":[{"code":9109,"message":"echoed `+secret+`"}],"result":null}`)
	_, err := c.ListA(context.Background(), "a.example.test")
	api, ok := err.(*APIError)
	if !ok || api.Status != 403 || len(api.Codes) != 1 || api.Codes[0] != 9109 {
		t.Fatalf("got %#v", err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "echoed") {
		t.Fatalf("the error repeats the body: %v", err)
	}
}

// TestUnreadableAnswers checks a 200 with a bad body, a non-JSON error page and a dead server.
func TestUnreadableAnswers(t *testing.T) {
	c, _ := fake(t, 200, "<html>")
	if _, err := c.ListA(context.Background(), "x"); err == nil {
		t.Error("an unreadable 200 was accepted")
	}
	c, _ = fake(t, 502, "<html>bad gateway</html>")
	if _, err := c.ListA(context.Background(), "x"); err == nil {
		t.Error("a 502 was accepted")
	}
	s := httptest.NewServer(http.NotFoundHandler())
	dead := New(s.Client(), s.URL, secret, "z")
	s.Close()
	if _, err := dead.ListA(context.Background(), "x"); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("a dead server must fail without the token: %v", err)
	}
}
