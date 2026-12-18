# CLAUDE.md — dns-updater

## Identity

One Go binary that makes one DNS-only `A` record in Cloudflare equal to the network's public IPv4 address, then exits. Run on a schedule. Standard library only. 0BSD.

## Invariants

1. **One name, never a delete.** It lists, creates or changes the single configured name. Two records of that name stop it with an error.
2. **Only a public IPv4 address is ever published.** Private, loopback, link-local, shared (`100.64/10`), IPv6 and unparsable answers are refused before any write (`internal/ipdetect`, tested).
3. **DNS-only, always.** Every write sets `proxied: false`; a proxied record is put right (the Radicle protocol cannot go through Cloudflare's proxy).
4. **The token is a mounted file, never an environment variable, a log line or an error.** Errors carry the HTTP status and Cloudflare's numeric codes, not response text (`internal/cloudflare`, tested). Redirects are refused so the token only goes to the configured host. The program prints no address either.
5. **TLS only**, except a loopback address in the tests.
6. **No target is compiled in**: the zone, the record and the token's path arrive at run time.

## Layout

`cmd/dns-updater` (flags, one run, exit status), `internal/config` (environment and its refusals), `internal/ipdetect` (the trace and the address rules), `internal/cloudflare` (list, create, update), `internal/syncer` (the decision table).

## Commands

`go vet ./... && go test -race ./... && golangci-lint run ./...`; `podman build -t dns-updater:dev .`

## Rules

Patch-only versions until mainnet. Backend code is Go or Rust, never JS/TS. Every declaration has a doc comment and comments say why (documentation standard, D144). Run `node scripts/check-docs.mjs --mark-done dns-updater` in the workspace after adding files.
