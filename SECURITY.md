# Security Policy

## Scope

This policy covers security issues in:

- The Go binary (`cmd/dns-updater`, `internal/*`): publishing a wrong address, writing to a record other than the configured one, leaking the API token or the address.
- The container image build (`Dockerfile`).
- The published images at `quay.io/meddleware-org/dns-updater` and `docker.io/meddleware/dns-updater`.

It does not cover Cloudflare's API, the Go standard library (report to the [Go security team](https://go.dev/security)), or operator misconfiguration (a token with wider permissions than documented).

## Security model (invariants)

1. **Only a public IPv4 address is published.** A private, loopback, link-local, shared (100.64/10), IPv6 or unparsable answer from the address source is refused before any write.
2. **One name, never a delete.** The program lists, creates or changes the single configured record; more than one record of that name stops it.
3. **The token is a mounted file.** It is never an environment variable, a log line or an error message; errors carry a status and Cloudflare's numeric codes only; redirects are refused so the token goes only to the configured host.
4. **TLS only** to the API and the address source.

A report that shows any of these failing is in scope and treated as high severity.

## Supported versions

Only the latest published image tag receives security fixes.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report by emailing **<security@meddleware.co.uk>** with a description, impact, and reproduction steps, and the image tag or commit tested. You will receive an acknowledgement within **3 business days** and a resolution plan within **14 days** for confirmed issues.

## Disclosure

Once a fix is released, a security advisory will be published on the GitHub repository. Reporters may be credited by name unless they prefer to remain anonymous.
