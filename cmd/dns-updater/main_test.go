// End-to-end tests of one run: a local address source and a local Cloudflare API, and the exit status and output of run.
package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// token is the stand-in credential that must never be printed.
const token = "tok-SECRET-value"

// harness starts both servers and returns the environment for a run plus the write counter.
func harness(t *testing.T, ipLine, existing string) (func(string) string, *atomic.Int32) {
	t.Helper()
	// The counter is what the "no write" tests assert on: every request that is not a read adds one.
	var writes atomic.Int32
	// The address source answers with the line the test wants to simulate.
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, ipLine) }))
	// The API checks the bearer token like the real one does, so a run with the wrong token fails the way it would in production.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `{"success":false,"errors":[{"code":10000}],"result":null}`)
			return
		}
		if r.Method != http.MethodGet {
			writes.Add(1)
		}
		_, _ = io.WriteString(w, `{"success":true,"errors":[],"result":`+existing+`}`)
	}))
	t.Cleanup(src.Close)
	t.Cleanup(api.Close)
	// The token file ends with a newline, as a mounted Secret written by a person often does; the reader must trim it.
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{
		"CF_API_BASE": api.URL, "CF_API_TOKEN_FILE": p, "CF_ZONE_ID": strings.Repeat("a", 32),
		"DNS_RECORD": "radicle.example.test", "IP_SOURCE_URL": src.URL,
	}
	return func(k string) string { return m[k] }, &writes
}

// capture runs fn with standard output and error redirected and returns both.
func capture(t *testing.T, fn func()) (string, string) {
	t.Helper()
	// run prints to the process's standard streams, so the tests swap them for pipes; the originals are restored before reading.
	oldOut, oldErr := os.Stdout, os.Stderr
	ro, wo, _ := os.Pipe()
	re, we, _ := os.Pipe()
	os.Stdout, os.Stderr = wo, we
	fn()
	_ = wo.Close()
	_ = we.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	var o, e bytes.Buffer
	_, _ = io.Copy(&o, ro)
	_, _ = io.Copy(&e, re)
	return o.String(), e.String()
}

// TestRunUpdates checks a changed address: exit 0, one write, and no address or token in the output.
func TestRunUpdates(t *testing.T) {
	env, writes := harness(t, "ip=198.51.100.7\n", `[{"id":"r1","type":"A","name":"radicle.example.test","content":"198.51.100.1","proxied":false,"ttl":300}]`)
	var code int
	out, errOut := capture(t, func() { code = run(context.Background(), env, false) })
	if code != 0 || writes.Load() != 1 || !strings.Contains(out, `"outcome":"updated"`) {
		t.Fatalf("code %d, writes %d, out %q, err %q", code, writes.Load(), out, errOut)
	}
	for _, s := range []string{token, "198.51.100"} {
		if strings.Contains(out+errOut, s) {
			t.Fatalf("the output repeats %q", s)
		}
	}
}

// TestRunUnchanged checks that a matching record causes no write.
func TestRunUnchanged(t *testing.T) {
	env, writes := harness(t, "ip=198.51.100.7\n", `[{"id":"r1","type":"A","name":"radicle.example.test","content":"198.51.100.7","proxied":false,"ttl":300}]`)
	var code int
	out, _ := capture(t, func() { code = run(context.Background(), env, false) })
	if code != 0 || writes.Load() != 0 || !strings.Contains(out, `"outcome":"unchanged"`) {
		t.Fatalf("code %d, writes %d, out %q", code, writes.Load(), out)
	}
}

// TestRunDryRunNeverWrites checks that -dry-run reads only.
func TestRunDryRunNeverWrites(t *testing.T) {
	env, writes := harness(t, "ip=198.51.100.7\n", `[]`)
	var code int
	out, _ := capture(t, func() { code = run(context.Background(), env, true) })
	if code != 0 || writes.Load() != 0 || !strings.Contains(out, "dry-run") {
		t.Fatalf("code %d, writes %d, out %q", code, writes.Load(), out)
	}
}

// TestRunRefusesAPrivateAddress checks that a private answer stops the run before any API call that writes.
func TestRunRefusesAPrivateAddress(t *testing.T) {
	env, writes := harness(t, "ip=192.168.200.20\n", `[]`)
	var code int
	_, errOut := capture(t, func() { code = run(context.Background(), env, false) })
	if code != 1 || writes.Load() != 0 || !strings.Contains(errOut, `"step":"detect"`) {
		t.Fatalf("code %d, writes %d, err %q", code, writes.Load(), errOut)
	}
}

// TestRunWrongToken checks that a refused token fails the run without printing the token.
func TestRunWrongToken(t *testing.T) {
	env, _ := harness(t, "ip=198.51.100.7\n", `[]`)
	wrong := func(k string) string {
		if k == "CF_API_TOKEN_FILE" {
			p := filepath.Join(t.TempDir(), "t")
			_ = os.WriteFile(p, []byte("some-other-token"), 0o600)
			return p
		}
		return env(k)
	}
	var code int
	out, errOut := capture(t, func() { code = run(context.Background(), wrong, false) })
	if code != 1 || strings.Contains(out+errOut, "some-other-token") || !strings.Contains(errOut, "10000") {
		t.Fatalf("code %d, out %q, err %q", code, out, errOut)
	}
}

// TestRunBadConfig checks that a missing setting fails fast.
func TestRunBadConfig(t *testing.T) {
	var code int
	_, errOut := capture(t, func() { code = run(context.Background(), func(string) string { return "" }, false) })
	if code != 1 || !strings.Contains(errOut, `"step":"config"`) {
		t.Fatalf("code %d, err %q", code, errOut)
	}
}

// TestNoRedirect checks that the token is never sent onward after a redirect.
func TestNoRedirect(t *testing.T) {
	if err := noRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("got %v", err)
	}
}
