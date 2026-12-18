// Package ipdetect finds the public IPv4 address this network presents to the internet.
//
// It asks Cloudflare's own trace endpoint (the DNS provider already sees the address, so no new party learns it) and refuses any answer that is
// not a public unicast IPv4 address, so a wrong or hostile reply can never be published.
package ipdetect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
)

// maxBody bounds what is read from the answer: a trace is under a kilobyte.
const maxBody = 8 << 10

// cgnat is the shared address space (RFC 6598): an address there is the provider's, not ours, and cannot be forwarded to.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Detect returns the public IPv4 address that source reports for the caller.
func Detect(ctx context.Context, hc *http.Client, source string) (netip.Addr, error) {
	// Every failure below is a fixed sentence: the transport's own text can hold the URL, and the answer's text is untrusted.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return netip.Addr{}, errors.New("the address source is not a valid request")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return netip.Addr{}, errors.New("the address source did not answer")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("the address source answered status %d", resp.StatusCode)
	}
	// The body is bounded before it is parsed, so a hostile or broken source cannot make the program read without limit.
	return parseTrace(io.LimitReader(resp.Body, maxBody))
}

// parseTrace reads the `key=value` lines of a trace and validates the `ip` one.
func parseTrace(r io.Reader) (netip.Addr, error) {
	// bufio.Scanner's default line limit (64 KiB) is larger than the body bound, so the bound is what stops a long line.
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok || k != "ip" {
			continue
		}
		return validate(strings.TrimSpace(v))
	}
	return netip.Addr{}, errors.New("the address source gave no ip line")
}

// validate accepts only a public unicast IPv4 address.
func validate(s string) (netip.Addr, error) {
	// Parse strictly (no zones, no ports): anything netip does not accept as an address is refused.
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, errors.New("the reported address does not parse")
	}
	// An IPv4-mapped IPv6 form is unmapped first; a real IPv6 address is refused (the record is an A record).
	a = a.Unmap()
	// The refusals, in order: not IPv4; then every class of address that is not reachable from the internet and so must never be published.
	switch {
	case !a.Is4():
		return netip.Addr{}, errors.New("the reported address is not IPv4")
	case !a.IsGlobalUnicast(), a.IsPrivate(), a.IsLoopback(), a.IsLinkLocalUnicast(), cgnat.Contains(a):
		return netip.Addr{}, errors.New("the reported address is not a public address")
	}
	return a, nil
}
