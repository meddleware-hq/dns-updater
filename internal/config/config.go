// Package config reads the updater's settings from the environment and refuses the ones that would be unsafe.
//
// Nothing is compiled in: the repository and the image are public, so the zone, the record and the token's location arrive at run time
// (a ConfigMap and a mounted Secret in the cluster). The token itself is never an environment variable: a variable is visible to
// every process in the container and to `kubectl describe`, a mounted file is not.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is everything one run needs.
type Config struct {
	// APIBase is the Cloudflare API root (https only; a test points it at a local server).
	APIBase string
	// TokenFile is the path of the file that holds the API token.
	TokenFile string
	// ZoneID is the identifier of the zone that holds the record (not secret).
	ZoneID string
	// Record is the fully qualified name of the one A record this program may touch.
	Record string
	// TTL is the record's time to live in seconds (60 to 86400; "automatic" is refused so a change takes effect on a known schedule).
	TTL int
	// IPSource is the URL that answers "which address do you see me as" in Cloudflare's trace format.
	IPSource string
	// Timeout bounds every HTTP request.
	Timeout time.Duration
	// Comment is stored on a record the program creates (it is not published in DNS).
	Comment string
}

// Defaults for the optional settings.
const (
	defaultAPIBase  = "https://api.cloudflare.com/client/v4"
	defaultIPSource = "https://1.1.1.1/cdn-cgi/trace"
	defaultTTL      = 300
	defaultTimeout  = 15 * time.Second
)

// Load reads the settings through getenv (os.Getenv in the binary, a map in tests) and validates them.
func Load(getenv func(string) string) (Config, error) {
	// Defaults first, then the optional overrides below, then validate: one place decides what is acceptable.
	c := Config{
		APIBase:   orDefault(getenv("CF_API_BASE"), defaultAPIBase),
		TokenFile: getenv("CF_API_TOKEN_FILE"),
		ZoneID:    getenv("CF_ZONE_ID"),
		Record:    strings.ToLower(strings.TrimSuffix(getenv("DNS_RECORD"), ".")),
		IPSource:  orDefault(getenv("IP_SOURCE_URL"), defaultIPSource),
		Timeout:   defaultTimeout,
		Comment:   getenv("RECORD_COMMENT"),
		TTL:       defaultTTL,
	}
	// A TTL that is not a number is an error, not a silent default: a typo would otherwise change how long a wrong address can live.
	if v := getenv("RECORD_TTL"); v != "" {
		ttl, err := strconv.Atoi(v)
		if err != nil {
			return Config{}, errors.New("RECORD_TTL is not a number")
		}
		c.TTL = ttl
	}
	// The timeout bounds a run that would otherwise hang; the ceiling keeps it shorter than the CronJob's own deadline.
	if v := getenv("HTTP_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 || d > 2*time.Minute {
			return Config{}, errors.New("HTTP_TIMEOUT must be a duration up to 2m")
		}
		c.Timeout = d
	}
	return c, c.validate()
}

// validate refuses a missing or unsafe setting. Messages name the setting, never its value (a value may be a secret's path or a zone).
func (c Config) validate() error {
	// The three settings with no safe default: each is named in the error, none is echoed.
	for name, v := range map[string]string{"CF_API_TOKEN_FILE": c.TokenFile, "CF_ZONE_ID": c.ZoneID, "DNS_RECORD": c.Record} {
		if v == "" {
			return fmt.Errorf("%s is required", name)
		}
	}
	// A zone id is 32 lowercase hex characters; anything else is a typo that would send the token to a wrong path.
	if len(c.ZoneID) != 32 || strings.Trim(c.ZoneID, "0123456789abcdef") != "" {
		return errors.New("CF_ZONE_ID is not a 32-character zone id")
	}
	// One concrete host name: a wildcard or a path-like value could make the program list or change more than the one record it is for.
	if !strings.Contains(c.Record, ".") || strings.ContainsAny(c.Record, "*/ ?#@") {
		return errors.New("DNS_RECORD must be one fully qualified host name (no wildcard)")
	}
	if c.TTL < 60 || c.TTL > 86400 {
		return errors.New("RECORD_TTL must be from 60 to 86400 seconds")
	}
	for name, raw := range map[string]string{"CF_API_BASE": c.APIBase, "IP_SOURCE_URL": c.IPSource} {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return fmt.Errorf("%s is not a URL", name)
		}
		// The token travels to APIBase: only TLS, except a loopback address for the tests.
		if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
			return fmt.Errorf("%s must be https", name)
		}
	}
	return nil
}

// isLoopback reports whether host is a loopback literal, the one place plain HTTP is allowed (tests only).
func isLoopback(host string) bool {
	return host == "127.0.0.1" || host == "::1" || host == "localhost"
}

// ReadToken returns the token from the file, trimmed. It refuses an empty file and a file that holds more than one line.
func (c Config) ReadToken() (string, error) {
	// The error never names the path: it is a mount point, but the habit is to say nothing about where a credential lives.
	b, err := os.ReadFile(c.TokenFile)
	if err != nil {
		return "", errors.New("the token file cannot be read")
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, "\r\n \t") {
		return "", errors.New("the token file must hold exactly one token")
	}
	return t, nil
}

// orDefault returns v, or d when v is empty.
func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
