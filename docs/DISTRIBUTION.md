# Running Event Horizon from published images

Event Horizon is distributed as three first-party images on GitHub Container
Registry (GHCR). The release compose file and the single-container command need
no checkout, no `docker build`, and no compiler toolchain on the host.

| Image | Service | What it is |
| --- | --- | --- |
| `ghcr.io/level1techs/eventhorizon` | `eventhorizon` | The FastAPI collector, SQLite database and the built Vue web UI. Publishes the API/UI port 8000. |
| `ghcr.io/level1techs/eventhorizon-bridge` | `tcp-bridge` | The TCP-to-HTTP bridge that delivers OpenWEC events to the collector. Listens on 9000 inside the compose network only. |
| `ghcr.io/level1techs/eventhorizon-openwec` | `openwec` | The pinned OpenWEC release with the Event Horizon configuration, rendered entrypoint and WEF subscription baked in. Publishes the WEF port 5986. |

All three follow the repository release tag. The collector and bridge are built
from this tree; the OpenWEC image is a thin wrapper over
`ghcr.io/cea-sec/openwec@sha256:8b9733e46f49302cc366533f026945715d9f40f5c257ceaa00368fe096473ab7`.

## Tags

The publish workflow (`.github/workflows/release.yml`) runs when a `v*` tag is
pushed. For a tag `v0.1.14` it publishes, on every image:

| Tag | Example | Notes |
| --- | --- | --- |
| Version | `0.1.14` | Follows the repository tag without the leading `v`. Use this for reproducible deployments. |
| Minor series | `0.1` | Moves with every patch release in that series. |
| Commit | `sha-<short>` | The commit the image was built from. |
| `latest` | `latest` | Only for a non-prerelease version. Do not use it where an upgrade must be deliberate. |

`EVENTHORIZON_VERSION` selects the tag used by `docker-compose.release.yml`.
It defaults to `latest`; set it to a version tag, for example in `.env`:

```bash
EVENTHORIZON_VERSION=0.1.14
```

The same version tag exists on all three images. Do not mix versions across
them: the OpenWEC wrapper, bridge and collector are released together.

## Architectures

The published images are **linux/amd64 only**. The pinned OpenWEC base image
is a single-platform amd64 manifest, so the WEF collector cannot be built for
arm64 without upstream support. The collector and bridge are published for
amd64 as well, so one host architecture runs the whole stack.

On an arm64 host (including Apple Silicon), Docker can run the images under
emulation. This works for evaluation and light use, but OpenWEC under QEMU is
slow and is not recommended for production event collection:

```bash
# Single container
docker run --platform linux/amd64 ...

# Compose: put this in .env, or add platform: linux/amd64 to each service
DOCKER_DEFAULT_PLATFORM=linux/amd64
```

## Two-command start

The release compose file is the only file to download. An `.env` is optional,
but `WELC_PUBLIC_URL` is required for helper scripts and for the OpenWEC
container to start (see below).

```bash
curl -fsSLO https://raw.githubusercontent.com/level1techs/eventhorizon/main/docker-compose.release.yml
printf 'WELC_PUBLIC_URL=http://192.0.2.10:8000\nEVENTHORIZON_VERSION=0.1.14\n' > .env
docker compose -f docker-compose.release.yml up -d
```

That pulls all three images and starts the stack. There is no `build:` and no
bind mount into a source tree: the compose file and `.env` are the only inputs.
`docker compose -f docker-compose.release.yml config` shows the resolved
configuration without starting anything.

Open `http://<host>:8000` (or `https://<host>:8000` with
`WELC_WEB_TLS=true`). On first start the collector generates a CA, a server
certificate and an admin token in named volumes.

### First login

With no `WELC_ADMIN_TOKEN`, `WELC_ADMIN_USER`/`WELC_ADMIN_PASSWORD` in `.env`,
the collector generates an admin token on first start and stores it at
`/data/admin_token` (mode 0600, in the `eventhorizon_data` volume):

```bash
docker compose -f docker-compose.release.yml exec eventhorizon cat /data/admin_token
```

Copy it into the sign-in box. To choose your own credential, set
`WELC_ADMIN_TOKEN`, or `WELC_ADMIN_USER` and `WELC_ADMIN_PASSWORD`, in `.env`.
`WELC_AUTH_MODE=none` turns admin authentication off and is only appropriate on
a trusted, isolated network.

### Ports

| Port | Service | Exposure |
| --- | --- | --- |
| 8000/tcp | `eventhorizon` | The web UI and HTTP API. Set `WELC_BIND_ADDRESS=127.0.0.1` behind a reverse proxy on the same host. |
| 5986/tcp | `openwec` | Windows Event Forwarding over mutual TLS. Set `WELC_WEF_BIND_ADDRESS` to restrict it. |
| 9000/tcp | `tcp-bridge` | Internal only. The compose file uses `expose`, not `ports`. |

`WELC_PUBLIC_URL` is the address agents use to reach the collector, not the
address you browse from. It must be resolvable from the endpoints and is
embedded in generated helper scripts and the server certificate. When native
WEF uses a different name or address, set `WELC_WEF_HOSTNAME` too. Until
`WELC_PUBLIC_URL` is set, helper endpoints answer 409 and the `openwec`
container exits with an explanation in its log.

### Single container

The API and web UI do not require OpenWEC or the bridge. This runs the
collector alone, with both volumes:

```bash
docker run -d --name eventhorizon -p 8000:8000 \
  -v eventhorizon_data:/data -v eventhorizon_certs:/certs \
  ghcr.io/level1techs/eventhorizon:latest
```

Add `-e WELC_PUBLIC_URL=http://<host>:8000` to enable helper scripts. Without
it, ingest still works but the helper endpoints answer 409. The admin token is
in the volume:

```bash
docker exec eventhorizon cat /data/admin_token
```

## GHCR visibility and authentication

A package published to GHCR is **private by default**, even when the source
repository is public. Public pulls work only after a package administrator
changes the package visibility to public (package page, "Package settings",
"Danger Zone"). Do this for all three packages after the first release, or
grant anonymous pull through an organization policy. All three v0.1.14
packages are public; `docs/VERSIONS.md`, "Published images", records the
anonymous verification.

For a private package, authenticate before pulling. A classic personal access
token with `read:packages`, or a fine-grained token with package read access:

```bash
echo "$GITHUB_TOKEN" | docker login ghcr.io -u <github-user> --password-stdin
```

The publish workflow authenticates with the repository's `GITHUB_TOKEN`
(`packages: write`), so no long-lived registry secret is stored in the
repository. The `org.opencontainers.image.source` label links each package to
the repository.

## Pin by digest

A tag can move; a digest cannot. `latest` follows every non-prerelease, `0.1`
moves with every patch in that series, and even `0.1.14` can be deleted and
re-pushed. A digest names one immutable manifest, so pin all three first-party
images:

```yaml
services:
  eventhorizon:
    image: ghcr.io/level1techs/eventhorizon@sha256:<collector-digest>
  tcp-bridge:
    image: ghcr.io/level1techs/eventhorizon-bridge@sha256:<bridge-digest>
  openwec:
    image: ghcr.io/level1techs/eventhorizon-openwec@sha256:<openwec-digest>
```

The repository carries `docker-compose.release.pinned.yml`: a copy of
`docker-compose.release.yml` with the three images pinned to the digests of the
current release. It is regenerated per release; do not edit it in place between
releases. The `v0.1.14` digests are recorded in `docs/VERSIONS.md`.

```bash
docker compose -f docker-compose.release.pinned.yml up -d --wait
```

To resolve a digest for a tag:

```bash
docker buildx imagetools inspect ghcr.io/level1techs/eventhorizon:0.1.14
# or, after a pull:
docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/level1techs/eventhorizon:0.1.14
```

`EVENTHORIZON_VERSION` is substituted into a tag position, so it cannot hold a
digest. If you keep using `docker-compose.release.yml`, pin with a small
override file instead, which replaces each image:

```yaml
# docker-compose.digests.yml
services:
  eventhorizon:
    image: ghcr.io/level1techs/eventhorizon@sha256:<collector-digest>
  tcp-bridge:
    image: ghcr.io/level1techs/eventhorizon-bridge@sha256:<bridge-digest>
  openwec:
    image: ghcr.io/level1techs/eventhorizon-openwec@sha256:<openwec-digest>
```

```bash
docker compose -f docker-compose.release.yml -f docker-compose.digests.yml up -d
```

Keep the override file next to the compose file and back it up with it. Record
the digests in the deployment's own notes; the workflow prints them in the job
summary on every release.

## Requirements

| Tool | Minimum | Why |
| --- | --- | --- |
| Docker Engine | 25 | The collector image healthcheck uses `--start-interval`. |
| Docker Compose | 2.26 | `eventhorizon_certs` is mounted by subpath, so OpenWEC and the bridge see only their published directories. |

The release compose file names both requirements in its header. On an older
Compose, use the fallback below rather than removing the subpath mounts.

### Certificate volume fallback

Without subpath support, mount the whole certificate volume read-only and point
each image at its published subdirectory. The override file in the repository
does exactly that:

```bash
docker compose -f docker-compose.release.yml \
               -f docker-compose.release.nosubpath.yml up -d
```

It sets `OPENWEC_CERT_DIR=/certs/openwec` and
`BRIDGE_CA_FILE=/certs/bridge/ca.pem`. The collector still owns the volume
read-write.

The whole volume also contains `ca-key.pem`, the CA private key. The collector
creates it mode 0600, owned by root, and OpenWEC runs as uid 1000, so the
OpenWEC process cannot read it. This is weaker isolation than the subpath
mount, where the file is not present in the container at all: prefer upgrading
Compose. `docs/CONFIGURATION.md`, "OpenWEC's copies", describes the published
layout.

### Building from source

The published images are the supported path. Building from a checkout with
`docker compose -f docker-compose.yml up -d --build` needs Docker Engine 25 and
Compose 2.26, and on Ubuntu the `docker-buildx` package: the OpenWEC wrapper
uses `COPY --chmod`, which needs the BuildKit/buildx builder that a bare
`docker.io` install does not provide.

## Upgrading without a checkout

The compose file and `.env` are all a deployment needs. Keep them in a small
directory, for example `/srv/eventhorizon`:

```bash
cd /srv/eventhorizon
sed -i 's/^EVENTHORIZON_VERSION=.*/EVENTHORIZON_VERSION=0.1.14/' .env
docker compose -f docker-compose.release.yml pull

# Stop before starting: OpenWEC learns its peer is gone only when a write
# fails, so an in-place recreate can lose one acknowledged batch.
docker compose -f docker-compose.release.yml down
docker compose -f docker-compose.release.yml up -d
docker compose -f docker-compose.release.yml ps
```

`down` keeps the named volumes. `down -v` deletes them and is never part of an
upgrade. Back up before every version change (next section).

To roll back, set `EVENTHORIZON_VERSION` to the previous release, `pull`, and
`down`/`up` again. Database migrations are one-way: if the newer release
migrated the schema, restore the `eventhorizon_data` backup taken before the
upgrade. The collector preserves `events.db.pre-3` on the schema 3 migration,
but that is a recovery aid, not a general rollback.

If the deployment was started from a checkout with `docker-compose.yml`, see
"Migrating a legacy deployment" before switching.

## Backup and restore

State is in four named volumes; two of them, `eventhorizon_data` and
`eventhorizon_certs`, are the ones that matter for a rebuild:

| Volume | Contents |
| --- | --- |
| `eventhorizon_data` | Events, findings, IOCs, benign rules, GUI settings and the generated admin token. |
| `eventhorizon_certs` | CA certificate and private key, server certificate and key, and the published OpenWEC/bridge copies. |
| `eventhorizon_openwec_db` | OpenWEC bookmarks and heartbeats. Losing them with `read_existing_events = false` leaves a gap. |
| `eventhorizon_bridge_quarantine` | Events the bridge could not deliver. |

Stop the stack first. The collector image contains `tar`; no extra tools are
needed.

```bash
cd /srv/eventhorizon
image="ghcr.io/level1techs/eventhorizon:${EVENTHORIZON_VERSION:-latest}"
docker compose -f docker-compose.release.yml down

for volume in eventhorizon_data eventhorizon_certs \
              eventhorizon_openwec_db eventhorizon_bridge_quarantine; do
  docker run --rm --entrypoint tar \
    -v "${volume}:/v:ro" -v "$PWD:/backup" "$image" \
    czf "/backup/${volume}.tgz" -C /v .
done
```

The `eventhorizon_certs` archive contains the CA private key. Treat it as a
secret: it lets anyone issue client certificates the collector trusts.

Restore into fresh volumes while the stack is stopped:

```bash
docker volume create eventhorizon_data
docker run --rm --entrypoint tar \
  -v eventhorizon_data:/v -v "$PWD:/backup:ro" \
  ghcr.io/level1techs/eventhorizon:0.1.14 \
  xzf /backup/eventhorizon_data.tgz -C /v
```

Repeat for each volume. Restore `eventhorizon_certs` before the first start if
existing Windows clients must keep trusting the same CA; otherwise the
collector generates a new CA and every endpoint has to re-enrol.

## Migrating a legacy deployment

The compose project is `eventhorizon` from 0.1.14; earlier releases used
`windows-event-collector`. A deployment those releases created keeps its data
under the old prefix - `windows-event-collector_eventhorizon_data`,
`windows-event-collector_openwec_db` and
`windows-event-collector_bridge_quarantine` - and its certificates in a host
directory (`${WELC_CERT_DIR_HOST:-./certs}`), not a volume. Nothing is renamed
automatically: a new project name starts a new, empty set of volumes, so the
collector would create a new database and a new CA and the existing events
would look lost.

Either keep addressing the old project - `docker compose -f docker-compose.release.yml -p windows-event-collector ...`,
or set `COMPOSE_PROJECT_NAME=windows-event-collector`
in `.env`; the compose file's `name:` does not override either - or copy the
data to the names the release compose uses (the table above) before the first
start. Copying is also the path from a checkout deployment to the release
compose; from a checkout created by 0.1.14 or later only the event data volume
differs (`eventhorizon_eventhorizon_data` against `eventhorizon_data`), because
the OpenWEC and quarantine names already match:

```bash
image=ghcr.io/level1techs/eventhorizon:0.1.14

# event data, OpenWEC database, bridge quarantine
for pair in \
  windows-event-collector_eventhorizon_data:eventhorizon_data \
  windows-event-collector_openwec_db:eventhorizon_openwec_db \
  windows-event-collector_bridge_quarantine:eventhorizon_bridge_quarantine; do
  old="${pair%%:*}"; new="${pair##*:}"
  docker volume create "$new"
  docker run --rm --entrypoint sh \
    -v "${old}:/from:ro" -v "${new}:/to" "$image" \
    -c 'cd /from && tar cf - . | (cd /to && tar xf -)'
done

# certificate directory (use its absolute path)
docker volume create eventhorizon_certs
docker run --rm --entrypoint sh \
  -v /absolute/path/to/certs:/from:ro -v eventhorizon_certs:/to "$image" \
  -c 'cd /from && tar cf - . | (cd /to && tar xf -)'
```

If the old project was started from a differently named directory, substitute
that project name. After the copy, start the release stack and verify that
Windows clients still forward (the CA and server certificate came across) and
that old bookmarks resume.

### Breaking change: the legacy `/data/ingest_token`

Earlier releases could read an ingest token from `/data/ingest_token`. This
release reads **only** `WELC_INGEST_TOKEN`. If the file exists and the variable
is unset, the collector refuses to start, with an error naming the file; this
prevents silently rejecting every WEF event the bridge sends. A fresh
`eventhorizon_data` volume has no such file.

When reusing or restoring an old data volume, read the token and decide:

```bash
# Read the old token
docker run --rm --entrypoint cat -v eventhorizon_data:/data \
  ghcr.io/level1techs/eventhorizon:0.1.14 /data/ingest_token

# Either put it in .env so the bridge and existing forwarders keep working:
#   WELC_INGEST_TOKEN=<the token>
# or delete the file to run with unauthenticated ingest:
docker run --rm --entrypoint rm -v eventhorizon_data:/data \
  ghcr.io/level1techs/eventhorizon:0.1.14 /data/ingest_token
```

Setting `WELC_INGEST_TOKEN=` to an empty value does not suppress the check: the
file is still present, so startup still stops. Set a real value or remove the
file. The bridge receives the same `WELC_INGEST_TOKEN` interpolation as
`BRIDGE_AUTH_TOKEN`, so the two cannot disagree.

## Verifying a deployment

```bash
docker compose -f docker-compose.release.yml ps
curl -s http://127.0.0.1:8000/api/v1/health          # {"status":"ok"}
curl -s -o /dev/null -w '%{http_code}\n' \
  http://127.0.0.1:8000/api/v1/config                # 401 without credentials
```

For WEF, check the TLS listener with the CA the collector generated:

```bash
docker compose -f docker-compose.release.yml cp \
  eventhorizon:/certs/ca.pem ./ca.pem
openssl s_client -connect 127.0.0.1:5986 -servername <wef-host> \
  -CAfile ./ca.pem </dev/null
```

`openssl s_client` should report `Verify return code: 0 (ok)`. If `openwec`
logs that files are not readable after 60 seconds, `WELC_PUBLIC_URL` is unset or
the collector failed to publish its certificates; check the collector log for
`TLS:` lines.

## Publishing a release (maintainers)

Push a `v*` tag, or run the **Release images** workflow by hand with a version
input. The workflow builds and pushes all three images for linux/amd64 with
provenance and SBOM attestations, then writes the image references and digests
to the job summary. It does not push to any other registry.

The three v0.1.14 packages are public. A new package (or a new organization)
still starts private, so set each package, or the organization policy, to
public before announcing anonymous pulls. `docs/VERSIONS.md` records the image
names, digests and the OpenWEC pin.
