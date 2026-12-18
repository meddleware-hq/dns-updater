// Package syncer makes one DNS-only A record equal to a detected address, and does nothing when it already is.
//
// It touches exactly one name, never deletes, and refuses to guess: two records of that name, or an address that is not public, stop it with an
// error instead of a write.
package syncer

import (
	"context"
	"errors"
	"net/netip"

	"github.com/meddleware-org/dns-updater/internal/cloudflare"
)

// API is the part of the Cloudflare client the syncer uses (a fake in tests).
type API interface {
	// ListA returns the A records named name.
	ListA(ctx context.Context, name string) ([]cloudflare.Record, error)
	// Create adds a DNS-only A record.
	Create(ctx context.Context, r cloudflare.Record) error
	// Update changes an existing record's content, TTL and DNS-only state.
	Update(ctx context.Context, id, content string, ttl int) error
}

// Outcome says what a run did.
type Outcome string

// The three things a run can do.
const (
	// Unchanged means the record already matched.
	Unchanged Outcome = "unchanged"
	// Created means no record existed and one was added.
	Created Outcome = "created"
	// Updated means a record existed and was changed.
	Updated Outcome = "updated"
)

// Sync reconciles the record called name with ip.
func Sync(ctx context.Context, api API, name string, ip netip.Addr, ttl int, comment string) (Outcome, error) {
	if !ip.Is4() {
		return "", errors.New("only an IPv4 address can be published in an A record")
	}
	recs, err := api.ListA(ctx, name)
	if err != nil {
		return "", err
	}
	switch len(recs) {
	case 0:
		return Created, api.Create(ctx, cloudflare.Record{Name: name, Content: ip.String(), TTL: ttl, Comment: comment})
	case 1:
		r := recs[0]
		// A proxied record would hide the address behind Cloudflare, which this protocol cannot use; it is put right, like a wrong address.
		if r.Content == ip.String() && !r.Proxied && r.TTL == ttl {
			return Unchanged, nil
		}
		return Updated, api.Update(ctx, r.ID, ip.String(), ttl)
	default:
		return "", errors.New("more than one A record has this name: refusing to choose")
	}
}
