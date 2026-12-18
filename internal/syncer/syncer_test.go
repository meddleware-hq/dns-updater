// Tests for the reconciliation: every branch of the decision, against a fake API.
package syncer

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/meddleware-org/dns-updater/internal/cloudflare"
)

// fake is an in-memory API that counts writes.
type fake struct {
	recs            []cloudflare.Record
	listErr         error
	creates, update int
	lastContent     string
}

// ListA returns the canned records.
func (f *fake) ListA(context.Context, string) ([]cloudflare.Record, error) { return f.recs, f.listErr }

// Create counts a write.
func (f *fake) Create(_ context.Context, r cloudflare.Record) error {
	f.creates++
	f.lastContent = r.Content
	return nil
}

// Update counts a write.
func (f *fake) Update(_ context.Context, _, content string, _ int) error {
	f.update++
	f.lastContent = content
	return nil
}

// ip is the address the tests publish.
var ip = netip.MustParseAddr("198.51.100.7")

// TestSync walks the decision table.
func TestSync(t *testing.T) {
	rec := func(content string, proxied bool, ttl int) cloudflare.Record {
		return cloudflare.Record{ID: "r1", Content: content, Proxied: proxied, TTL: ttl}
	}
	cases := []struct {
		name         string
		recs         []cloudflare.Record
		want         Outcome
		creates, ups int
	}{
		{"absent is created", nil, Created, 1, 0},
		{"same is untouched", []cloudflare.Record{rec("198.51.100.7", false, 300)}, Unchanged, 0, 0},
		{"new address is updated", []cloudflare.Record{rec("198.51.100.1", false, 300)}, Updated, 0, 1},
		{"proxied is put right", []cloudflare.Record{rec("198.51.100.7", true, 300)}, Updated, 0, 1},
		{"other ttl is put right", []cloudflare.Record{rec("198.51.100.7", false, 1)}, Updated, 0, 1},
	}
	for _, c := range cases {
		f := &fake{recs: c.recs}
		got, err := Sync(context.Background(), f, "a.example.test", ip, 300, "")
		if err != nil || got != c.want || f.creates != c.creates || f.update != c.ups {
			t.Errorf("%s: got %q, %v, %d creates, %d updates", c.name, got, err, f.creates, f.update)
		}
		if got != Unchanged && f.lastContent != "198.51.100.7" {
			t.Errorf("%s: wrote %q", c.name, f.lastContent)
		}
	}
}

// TestSyncRefusals checks the cases that must stop without a write.
func TestSyncRefusals(t *testing.T) {
	two := &fake{recs: []cloudflare.Record{{ID: "a"}, {ID: "b"}}}
	if _, err := Sync(context.Background(), two, "a.example.test", ip, 300, ""); err == nil || two.update+two.creates != 0 {
		t.Errorf("two records: %v, %d writes", err, two.update+two.creates)
	}
	down := &fake{listErr: errors.New("boom")}
	if _, err := Sync(context.Background(), down, "a.example.test", ip, 300, ""); err == nil || down.update+down.creates != 0 {
		t.Errorf("list failure: %v", err)
	}
	v6 := &fake{}
	if _, err := Sync(context.Background(), v6, "a.example.test", netip.MustParseAddr("2001:db8::1"), 300, ""); err == nil || v6.creates != 0 {
		t.Errorf("IPv6 accepted: %v", err)
	}
}
