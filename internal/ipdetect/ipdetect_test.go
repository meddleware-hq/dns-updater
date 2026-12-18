// Tests for the address detection: a good trace, every refused address, and a failing source.
package ipdetect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// serve returns a server that answers every request with the given status and body.
func serve(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

// TestDetect checks a real-shaped trace.
func TestDetect(t *testing.T) {
	s := serve(t, 200, "fl=1f1\nh=1.1.1.1\nip=198.51.100.7\nts=1\nloc=GB\n")
	a, err := Detect(context.Background(), s.Client(), s.URL)
	if err != nil || a.String() != "198.51.100.7" {
		t.Fatalf("got %v, %v", a, err)
	}
}

// TestRefusedAddresses checks that private, loopback, shared, link-local, IPv6, multicast and unparsable answers are never returned.
func TestRefusedAddresses(t *testing.T) {
	for _, ip := range []string{"10.0.0.1", "192.168.200.20", "172.16.5.5", "127.0.0.1", "100.64.1.1", "169.254.1.1", "224.0.0.1", "0.0.0.0", "::1", "2001:db8::1", "not-an-ip", ""} {
		s := serve(t, 200, "ip="+ip+"\n")
		if a, err := Detect(context.Background(), s.Client(), s.URL); err == nil {
			t.Errorf("%q accepted as %v", ip, a)
		}
	}
}

// TestMappedIPv4 checks that an IPv4-mapped IPv6 form of a public address is accepted as IPv4.
func TestMappedIPv4(t *testing.T) {
	s := serve(t, 200, "ip=::ffff:198.51.100.7\n")
	if a, err := Detect(context.Background(), s.Client(), s.URL); err != nil || a.String() != "198.51.100.7" {
		t.Fatalf("got %v, %v", a, err)
	}
}

// TestSourceFailures checks a missing ip line, a bad status and an unreachable source.
func TestSourceFailures(t *testing.T) {
	for name, s := range map[string]*httptest.Server{"no ip line": serve(t, 200, "loc=GB\n"), "status 500": serve(t, 500, "ip=198.51.100.7\n")} {
		if _, err := Detect(context.Background(), s.Client(), s.URL); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	dead := serve(t, 200, "")
	url := dead.URL
	dead.Close()
	if _, err := Detect(context.Background(), http.DefaultClient, url); err == nil || strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("an unreachable source must fail without the address: %v", err)
	}
}

// TestBodyBound checks that a huge body is cut at the limit rather than read whole.
func TestBodyBound(t *testing.T) {
	s := serve(t, 200, strings.Repeat("x", 1<<20)+"\nip=198.51.100.7\n")
	if _, err := Detect(context.Background(), s.Client(), s.URL); err == nil {
		t.Fatal("a line past the bound was read")
	}
}
