// Tests for the configuration: defaults, every refusal, and the token file rules.
package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// zone is a syntactically valid zone id used by the tests.
const zone = "0123456789abcdef0123456789abcdef"

// env builds a getenv from a map.
func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// good is the smallest valid environment.
func good() map[string]string {
	return map[string]string{"CF_API_TOKEN_FILE": "/t", "CF_ZONE_ID": zone, "DNS_RECORD": "Radicle.Example.Test."}
}

// TestLoadDefaults checks the defaults and that the record name is normalised.
func TestLoadDefaults(t *testing.T) {
	c, err := Load(env(good()))
	if err != nil {
		t.Fatal(err)
	}
	if c.Record != "radicle.example.test" || c.TTL != 300 || c.APIBase != defaultAPIBase || c.IPSource != defaultIPSource {
		t.Fatalf("unexpected defaults: %+v", c)
	}
}

// TestLoadRefusals checks that each unsafe setting is refused, and that the message never repeats the value.
func TestLoadRefusals(t *testing.T) {
	// Each case overrides one setting of the good environment; the table is the list of unsafe inputs this package must refuse.
	cases := map[string]map[string]string{
		"missing token file": {"CF_API_TOKEN_FILE": ""},
		"missing zone":       {"CF_ZONE_ID": ""},
		"missing record":     {"DNS_RECORD": ""},
		"short zone":         {"CF_ZONE_ID": "abc"},
		"uppercase zone":     {"CF_ZONE_ID": strings.ToUpper(zone)},
		"wildcard record":    {"DNS_RECORD": "*.example.test"},
		"bare label":         {"DNS_RECORD": "radicle"},
		"low ttl":            {"RECORD_TTL": "10"},
		"high ttl":           {"RECORD_TTL": "100000"},
		"text ttl":           {"RECORD_TTL": "soon"},
		"plain http api":     {"CF_API_BASE": "http://api.example.test"},
		"plain http source":  {"IP_SOURCE_URL": "http://203.0.113.1/trace"},
		"bad timeout":        {"HTTP_TIMEOUT": "forever"},
		"huge timeout":       {"HTTP_TIMEOUT": "1h"},
	}
	for name, over := range cases {
		m := good()
		for k, v := range over {
			m[k] = v
		}
		_, err := Load(env(m))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, v := range over {
			if v != "" && strings.Contains(err.Error(), v) {
				t.Errorf("%s: the message repeats the value", name)
			}
		}
	}
}

// TestLoopbackHTTPAllowed checks that the test servers' plain-HTTP loopback address is accepted and nothing else is.
func TestLoopbackHTTPAllowed(t *testing.T) {
	m := good()
	m["CF_API_BASE"] = "http://127.0.0.1:1234"
	if _, err := Load(env(m)); err != nil {
		t.Fatal(err)
	}
}

// TestReadToken checks the one-token rule.
func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) Config {
		p := filepath.Join(dir, "t")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return Config{TokenFile: p}
	}
	if tok, err := write("abc123\n").ReadToken(); err != nil || tok != "abc123" {
		t.Fatalf("got %q, %v", tok, err)
	}
	for _, bad := range []string{"", "\n", "two tokens", "a\nb"} {
		if _, err := write(bad).ReadToken(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := (Config{TokenFile: filepath.Join(dir, "absent")}).ReadToken(); err == nil || strings.Contains(err.Error(), dir) {
		t.Errorf("a missing file must fail without the path: %v", err)
	}
}
