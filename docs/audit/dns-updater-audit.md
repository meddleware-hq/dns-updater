# Security Audit — `dns-updater`

**Classification:** Internal security review (first pass, the day the repository was created; the external review is informational under ADR-0009)
**Project:** dns-updater  (a Go program that keeps one DNS-only A record in Cloudflare equal to the public IPv4 address of the network it runs on)
**Project type:** Go batch program + image (one run, one decision, exit; no server, no listener)
**Template:** AUDIT_TEMPLATE.md (2026-11-01) + AUDIT_TEMPLATE_GO.md (2026-10-08) + AUDIT_TEMPLATE_IMG.md (2026-10-08) + AUDIT_TEMPLATE_DOCS.md (2026-11-20) + AUDIT_TEMPLATE_CONF.md (2026-11-26).
  Not triggered: AUTH (it issues and verifies no credential; it holds one API token, covered below), PX, DB, PRIV (it stores nothing about a person; the address it handles is the operator's own network address and is published by design), IOP, RFC (no standard is implemented beyond HTTP and the DNS record format), TS, RUST, SUI, SEAL, WAL, OPS, HOST, PLATFORM.
**Go:** `go 1.26.6`, `toolchain go1.26.12`; CI uses `go-version-file: go.mod`; the Dockerfile builder is checked against the `toolchain` line
**Modules:** none (standard library only; no `go.sum`)
**Entry points:** `cmd/dns-updater` (flags `-dry-run`, `-version`; no listener)
**Upstreams:** `https://1.1.1.1/cdn-cgi/trace` (the address), `https://api.cloudflare.com/client/v4` (the record)
**Base images:** build `golang:1.26.12-bookworm` pinned by digest; runtime `scratch` (the binary and the builder's CA bundle)   **Runtime user:** `USER 65534:65534`
**Deployment status:** unreleased; manifests prepared in the workspace (`post-bootstrap/dns-updater`); the API token is the maintainer's to create
**Review date:** 2026-12-18
**Reviewer:** Internal review
**Severity ceiling:** Medium — a leaked token can edit every record in its zone, and a wrong address published would send the seed's traffic (and a user's connections) to another host. Realised ceiling at this pass: **Low** (F1, F2), both accepted with the reasons recorded.
**Status:** first-pass baseline (2026-12-18)

**Front matter (DOCS, CONF):**

| Field | Value |
| --- | --- |
| Documentation status | README, CHANGELOG, CONTRIBUTING, SECURITY, LICENSE (0BSD), CLAUDE.md, AGENTS.md, llms.txt present; `check-docs.mjs --report dns-updater` is run after every commit that adds files |
| Configuration surface | `CF_API_TOKEN_FILE`, `CF_ZONE_ID`, `DNS_RECORD`, `RECORD_TTL`, `IP_SOURCE_URL`, `CF_API_BASE`, `HTTP_TIMEOUT`, `RECORD_COMMENT` |
| Values that can carry a credential | `CF_API_TOKEN_FILE` names a file that holds the token; no variable holds the token itself |

---

## Executive summary

A short batch program. It asks Cloudflare's trace endpoint which address it is seen as, refuses anything that is not a public unicast IPv4 address, then makes the one configured A record equal to it (create, change or leave) and exits. It never deletes, never touches another name, always writes DNS-only, reads the token from a mounted file and keeps the token and the address out of every log line and error. The remaining risk is the token's breadth (Cloudflare cannot scope a token to one record, F1) and the single address source (F2).

## Threat model / trust boundaries

| Actor / authority | What it holds or proves | What it can do | What bounds it |
| --- | --- | --- | --- |
| The address source (`1.1.1.1`, Cloudflare) | the observed address | report a wrong address | TLS; validation refuses non-public and non-IPv4 answers; a wrong *public* address would be published (F2) |
| The API token's holder | the DNS permission with Edit access, on one zone | change any record in that zone | the token lives only in the Secret this Job mounts; expiry; rotation (F1) |
| This program | the token for one run | change one record | it names one record, lists before it writes, refuses ambiguity, never deletes |
| A network attacker | nothing | read or alter traffic | TLS on both calls; redirects refused so the token only goes to the configured host |
| Anyone on the internet | nothing | read the published address | by design (the record is public); see the workspace's `CLOUDFLARE.md` §2.9 |

## Severity scale

Critical / High / Medium / Low / Info / Positive, as in `AUDIT_TEMPLATE.md`.

## Scope

In scope: `cmd/dns-updater`, `internal/*`, `Dockerfile`, `.github/workflows/*`, the documents. Out of scope: Cloudflare's API, the deployment (`post-bootstrap/dns-updater`, audited with the platform). Commands used: `go vet`, `go test -race`, `golangci-lint`, `govulncheck` and Trivy (CI).

## Findings

### F1 — The API token can edit every record in its zone
**Severity:** Low   **Disposition:** ACCEPTED (revisit if Cloudflare offers per-record scopes)
**Where:** the token (not this repository)
**Issue:** a Cloudflare API token is scoped to a zone, not a record, so the credential this program needs can also change every other record in that zone.
**Impact:** a stolen token could redirect hostnames of the zone.
**Remediation / evidence:** the token is only ever a file in one Secret mounted by one CronJob in a namespace whose policies allow it to reach only Cloudflare; it has an expiry; the README documents the exact permission; the maintainer rotates by creating a new token and deleting the old. A client-IP filter is not used because the address it would pin is the one that changes.

### F2 — One address source decides what is published
**Severity:** Low   **Disposition:** ACCEPTED
**Where:** `internal/ipdetect`
**Issue:** a single endpoint reports the address; a wrong but *public* answer would be published.
**Impact:** the seed becomes unreachable by name until the next run corrects it; no secret is exposed (the address is public anyway).
**Remediation / evidence:** the source is the DNS provider itself (no new party learns the address) over TLS; every non-public, IPv6 and unparsable answer is refused (tested); the run repeats on the schedule and self-corrects.

### F3 — Positive: the token and the address never reach a log
The token is read from a file, never from the environment; every error is a fixed sentence or a status plus numeric codes, never a response body or a path; `main_test.go` asserts that neither the token nor the address appears in standard output or error; redirects are refused.

### F4 — Positive: it can only do one small thing
One configured name, listed before it is written, never deleted, always DNS-only, and an ambiguity (two records) is an error. `syncer_test.go` walks the whole decision table.

### F5 — Positive: the image is minimal
`scratch`, non-root, one static binary and a CA bundle, no shell, no package manager, no listener.

---

## Section A — Invariant verification matrix

| # | Invariant | Enforced / asserted at | Proven by | Status |
| --- | --- | --- | --- | --- |
| I1 | Only a public IPv4 address is published | `internal/ipdetect.validate` | `TestRefusedAddresses`, `TestMappedIPv4`, `TestRunRefusesAPrivateAddress` | HOLDS |
| I2 | One name; never a delete; ambiguity is an error | `internal/syncer.Sync` | `TestSync`, `TestSyncRefusals` | HOLDS |
| I3 | Writes are DNS-only | `internal/cloudflare` | `TestCreateAndUpdateAreDNSOnly` | HOLDS |
| I4 | The token is not in any log or error | `internal/cloudflare`, `cmd` | `TestRefusalCarriesCodesNotBody`, `TestRunUpdates`, `TestRunWrongToken` | HOLDS |
| I5 | TLS only (loopback allowed in tests) | `internal/config` | `TestLoadRefusals` | HOLDS |
| I6 | The token goes only to the configured host | `noRedirect` | `TestNoRedirect` | HOLDS |
| I7 | The record id cannot rewrite the request path | `Client.Update` | `TestUpdateRefusesOddIDs` | HOLDS |

## Section B — Supply-chain, publish-authority & capability matrix

### B.1 Dependency & CVE risk

| Dependency | Pin | Update path | Risk |
| --- | --- | --- | --- |
| Go standard library | `go.mod` toolchain line, builder digest | deliberate, with the builder image | govulncheck in CI |
| `golang` builder image | digest | Dependabot (Docker group; minor and major ignored by policy D52) | build-time only |
| GitHub Actions | by SHA | Dependabot | as the fleet |

### B.2 Publish authority, capabilities & secret custody

Publish secrets (`QUAY_USERNAME`, `QUAY_TOKEN`, `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`) are per-repository, set by the maintainer with `scripts/set-image-secrets.sh dns-updater`. The cosign signature is keyless. The API token is not in this repository, its CI or its image.

## Section C — Test-coverage & hermetic/live split

Coverage grade B+: every package has tests against local servers (no network); the packages are at 93 to 100 percent, `main` at 74. Live-only: the real Cloudflare API and the real trace endpoint (the first run in the cluster, with `-dry-run`).

## Section D — Deployment-readiness gates

### pre-localnet
- [x] Tests, lint, vet pass locally
### pre-testnet
- [ ] Release `v0.0.1`, publish, pin by consensus; the maintainer creates the token and the Secret; a `-dry-run` Job reads the record; the CronJob runs
### pre-mainnet
- [ ] Nothing specific; the seed's own gates (FU-0254) apply

## Cross-project themes

Secrets: one token, one Secret, one consumer. Supply chain: no module dependencies. Observability: one JSON line per run; a failed Job is the alert signal.

## Normative requirements (MUST / MUST NOT)

1. The program MUST publish only a public unicast IPv4 address and MUST write only the configured name, DNS-only. (Holds.)
2. The program MUST NOT print or log the token or the address, and MUST NOT delete a record. (Holds.)
3. The token MUST be delivered as a file and MUST NOT be committed, put in an environment variable or shared in a conversation. (Deployment rule.)

## Implementation suggestions (SHOULD / MAY)

- MAY require a second address source to agree before a change, if single-source errors are ever seen (F2).
- MAY add an `AAAA` mode if the network gets IPv6.

## Open questions (`OQ#`)

- OQ1 (answered 2026-12-18): an alert on failure already exists: the workspace rule `CronJobLastRunFailed` (ADR-0008) covers every CronJob and fires when a run has not succeeded for two hours. The token's expiry (2027-12-18) is checked by the workspace gate `scripts/check-credential-expiry.sh`.

## Risks (residual)

A stolen token edits the zone (F1); a wrong public address from the source until the next run (F2).

## Re-verification log

| Date | What | Result |
| --- | --- | --- |
| 2026-12-18 | First pass; `go vet`, `go test -race`, `golangci-lint` pass locally | baseline |
