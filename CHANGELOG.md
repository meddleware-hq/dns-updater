# Changelog

## [Unreleased]

## [0.0.2] - 2026-12-19

### Changed

- Published from the GitHub organisation `meddleware-hq`: the repository moved, so the release signature, provenance and registry namespace follow. No code change.

## [0.0.1] - 2026-12-18

### Added
- The updater: detects the public IPv4 address through Cloudflare's trace endpoint, validates it, and makes one DNS-only `A` record equal to it (create, update or leave), refusing ambiguity.
- Configuration from the environment, the token from a mounted file; `-dry-run`; CI (lint, race tests, govulncheck, Trivy) and the signed publish workflow.
