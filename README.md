# dns-updater

Keeps **one DNS-only `A` record** in Cloudflare equal to the public IPv4 address of the network it runs on, then exits. It exists for a home or
colocation network whose address can change while a service (the Radicle seed) must be reachable by name; it is run on a schedule (a Kubernetes CronJob).
Go, standard library only, 0BSD.

One run does this, and nothing else:

1. asks `https://1.1.1.1/cdn-cgi/trace` (Cloudflare's own endpoint: the DNS provider already sees the address, so no new party learns it) which address it is seen as;
2. refuses any answer that is not a **public unicast IPv4** address (private, loopback, link-local, shared `100.64/10`, IPv6 and anything unparsable never reach DNS);
3. lists the `A` records with exactly the configured name in the configured zone;
4. creates the record if there is none, changes it if the address, the TTL or the proxy flag differ (it is always set **DNS-only**), does nothing if it already matches,
   and **refuses** if there is more than one record of that name.

It never deletes, never touches another name, and never prints the address or the token. The exit status is 0 when the record is right and 1 when it could not be made right,
so a failing Job is visible to the cluster's alerts.

## Configuration

| Variable | Required | Meaning |
| --- | --- | --- |
| `CF_API_TOKEN_FILE` | yes | Path of the file holding the API token (a mounted Secret). The token is never an environment variable. |
| `CF_ZONE_ID` | yes | The zone's 32-character id (not secret). |
| `DNS_RECORD` | yes | The fully qualified record name; no wildcard. |
| `RECORD_TTL` | no | Seconds, 60 to 86400 (default 300). |
| `IP_SOURCE_URL` | no | Default `https://1.1.1.1/cdn-cgi/trace`; https only. |
| `CF_API_BASE` | no | Default `https://api.cloudflare.com/client/v4`; https only. |
| `HTTP_TIMEOUT` | no | Default 15s, at most 2m. |
| `RECORD_COMMENT` | no | Dashboard note stored on a record this program creates. |

Flags: `-dry-run` (detect and read, never write), `-version`.

## The token

Create it in the Cloudflare dashboard: **My Profile → API Tokens → Create Token → Create Custom Token**, the permission **DNS** with access **Edit** (not **DNS Settings**; nothing under **Zone**; the program is given the zone id), resource **Include · Specific zone ·** the one zone,
an expiry (one year is reasonable; set a reminder four weeks before), and no client-IP filter (the address it protects is the one that changes). A token cannot be limited to a single record: it can edit every record in
that zone, so it lives only in a Secret that this one Job mounts, and it is rotated by creating a new one and deleting the old.

## Build and test

```bash
go vet ./... && go test -race ./... && golangci-lint run ./...
podman build --build-arg VERSION=dev -t dns-updater:dev .
```

Published images (`quay.io/meddleware-org/dns-updater`, also on Docker Hub) are signed keyless with cosign by `docker-publish.yml` on a `v*` tag.
