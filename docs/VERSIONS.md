# Version record

What Event Horizon 0.1.16 is built from and runs on, recorded on 2026-12-23.
Support windows come from the upstream schedules named in each section, as
published on that date. **Unverified** marks what could not be checked.
Update this file whenever a pin changes.

## Event Horizon

| Where | Version |
| --- | --- |
| `Dockerfile`, `openwec/Dockerfile.bridge` (`ARG VERSION`, image label `org.opencontainers.image.version`) | 0.1.16 |
| `WELC_VERSION` default (reported by `GET /api/v1`, and by `GET /api/v1/health` to signed-in callers) | 0.1.16 |
| `frontend/package.json` `version` | 0.1.16 |
| Published image tags | the repository tag without the leading `v`; the workflow passes it as `VERSION` to the collector and bridge builds |

## Published images

The release workflow (`.github/workflows/release.yml`) publishes three
first-party images to GitHub Container Registry, all linux/amd64:

| Image | Built from | Contents |
| --- | --- | --- |
| `ghcr.io/level1techs/eventhorizon` | `Dockerfile`, context `.` | Collector, SQLite, web UI |
| `ghcr.io/level1techs/eventhorizon-bridge` | `openwec/Dockerfile.bridge`, context `openwec` | TCP-to-HTTP bridge |
| `ghcr.io/level1techs/eventhorizon-openwec` | `openwec/Dockerfile`, context `openwec` | OpenWEC v0.3.0 with the Event Horizon template, entrypoint and subscription baked in |

Each image gets the release version (`X.Y.Z`), the major/minor series (`X.Y`),
`sha-<short>` and, for a non-prerelease, `latest`. They follow the repository
tag together; `EVENTHORIZON_VERSION` in `docker-compose.release.yml` selects it.
`docs/DISTRIBUTION.md` covers tags, digests, visibility and upgrades.

### Published images (v0.1.15)

`v0.1.15` was published on 2026-12-13 by the release workflow (run 49049835021,
success). These digest references are immutable; `docker-compose.release.pinned.yml`
uses them. Re-resolve them from the workflow's job summary rather than copying a
tag, and record each release here.

| Image | Digest reference |
| --- | --- |
| Collector | `ghcr.io/level1techs/eventhorizon@sha256:b7025a8103ca5f61ed291d8bf9aeb53a0e51664bcb6a8d271f2f902dbb461b75` |
| Bridge | `ghcr.io/level1techs/eventhorizon-bridge@sha256:fb9176292255b7a9278fabe781dbdb8c38cad27b6de9b327593236690e2fcb18` |
| OpenWEC wrapper | `ghcr.io/level1techs/eventhorizon-openwec@sha256:534854dff7b6709a46fa6e9f8452a2835af49b64c9daee844c5723cd5cea3597` |

All three packages are **public**. On 2026-12-13, a host with no Docker
credentials (an empty `DOCKER_CONFIG`, no `~/.docker/config.json`, no credential
helper) pulled every v0.1.15 tag and digest anonymously. Every image carries
`org.opencontainers.image.version=0.1.15` and
`org.opencontainers.image.revision=117dc058f4dc1c6e397c946b6b514b0ed5af223b`,
the v0.1.15 tag commit. A three-service consumer run of
`docker-compose.release.yml` (host ports shifted to 18000 and 15986, isolated
project and volumes) came up 3/3 healthy, reported version 0.1.15, returned 401
for an anonymous `GET /api/v1/config`, and passed `openssl s_client -verify_ip
127.0.0.1` against the WEF listener on 15986 (`Verify return code: 0 (ok)`).

### Published images (v0.1.14) - previous release

`v0.1.14` was published on 2026-12-12 by the release workflow (run 49035906635,
success). These digest references are immutable; `docker-compose.release.pinned.yml`
uses them. Re-resolve them from the workflow's job summary rather than copying a
tag, and record each release here.

| Image | Digest reference |
| --- | --- |
| Collector | `ghcr.io/level1techs/eventhorizon@sha256:c7f5c21414aeac1b74c59a7a838fed62a194eee3947eac2e84a6661bea752a01` |
| Bridge | `ghcr.io/level1techs/eventhorizon-bridge@sha256:8361b6801668e551707bbee080656e6eaea85695077a37c071644bad6fb5221b` |
| OpenWEC wrapper | `ghcr.io/level1techs/eventhorizon-openwec@sha256:8a5f30e1e2653110ab10fc9d1da5ced08905f657c23584bbf97a5881fc37caaa` |

All three packages are **public**. On 2026-12-12, a host with no Docker
credentials (an empty `DOCKER_CONFIG`, no `~/.docker/config.json`, no credential
helper) pulled every v0.1.14 image anonymously. Polling began at 23:11:19Z: the
collector was already public, the OpenWEC wrapper succeeded at 23:13:23Z and the
bridge at 23:13:47Z. Each digest above was then resolved from a fresh anonymous
`docker pull` at 23:14Z, and `docker-compose.release.pinned.yml` pins these three
digests.

### Published images (v0.1.13) - previous release

The v0.1.13 digests remain valid and immutable; they are kept here for anyone
pinned to that release.

| Image | Digest reference |
| --- | --- |
| Collector | `ghcr.io/level1techs/eventhorizon@sha256:3458230350338d84140b6ef418f750a265fcac5b0b2f89a156eb58ff2a805e69` |
| Bridge | `ghcr.io/level1techs/eventhorizon-bridge@sha256:83d9fed70e364946dc39dbb28738e8cb267977b0e0cb47b905f23dea411cb333` |
| OpenWEC wrapper | `ghcr.io/level1techs/eventhorizon-openwec@sha256:0ad027911d951dadfc5b1207cb1c6e611695f1762f6fb2eec9ad537f99cde694` |

The OpenWEC wrapper does not build upstream OpenWEC. It starts from the digest
below and copies three files into it. The OpenWEC binary inside therefore has
the upstream version, revision and platform pin (v0.3.0 below), while the
published wrapper image carries the Event Horizon release labels:
`org.opencontainers.image.version` is `0.1.16`, set by the release workflow.

## Python

| Item | Value |
| --- | --- |
| Version | 3.13, from the `python:3.13-slim` base image of both images; CI uses 3.13 as well |
| Patch release in a built image | the newest 3.13.x when the image is built (the tag moves); **unverified** for any particular build |
| Support window | first release 2024-10-07; security fixes only now; end of life 2029-10 (Python release cycle, <https://peps.python.org/api/release-cycle.json>) |

### Collector dependencies

`backend/requirements.txt` pins every direct dependency exactly; a test
enforces it.

| Package | Pinned version |
| --- | --- |
| fastapi | 0.116.1 |
| starlette | 0.47.3 |
| `uvicorn[standard]` | 0.35.0 |
| pydantic | 2.13.4 |
| pydantic-settings | 2.10.1 |
| aiosqlite | 0.20.0 |
| python-multipart | 0.0.18 |
| httpx | 0.28.1 |
| sse-starlette | 2.2.1 |
| cryptography | 51.0.1 |

The packages these depend on are not pinned: an image build installs the
newest versions their requirements allow. In the reference environment on
2026-12-10 they were annotated-types 0.8.0, anyio 4.16.0, certifi 2026.11.20,
cffi 2.1.1, click 8.5.1, h11 0.16.0, httpcore 1.0.9, httptools 0.9.0, idna
3.21, pycparser 3.12, pydantic-core 2.46.4, python-dotenv 1.2.4, PyYAML 6.0.4,
typing-extensions 4.16.0, typing-inspection 0.4.5, uvloop 0.24.0, watchfiles
1.3.0 and websockets 17.4. A built image may differ.

Support windows of these projects were not checked: **unverified**.

### Bridge dependencies

`openwec/requirements-bridge.txt` pins httpx 0.28.1, the same version the
collector uses. Its own dependencies (anyio, certifi, h11, httpcore, idna,
typing-extensions) are not pinned.

## Frontend toolchain

The web UI is built with Node 26 from `frontend/package-lock.json`
(lockfile version 3). The committed bundle in `backend/static` was built
that way (`npm ci && npm run build`), and CI builds with Node 26 too. The
exact Node 26 release of the committed build was not recorded.

| Package | `package.json` range | Locked version |
| --- | --- | --- |
| vue | ^3.5.41 | 3.5.42 |
| vue-router | ^4.6.4 | 4.6.4 |
| vite | ^8.2.2 | 8.3.0 |
| rolldown (through vite) | | 1.2.8 |
| @vitejs/plugin-vue | ^6.0.8 | 6.0.8 |
| typescript | ~6.0.2 | 6.0.3 |
| vue-tsc | ^3.3.11 | 3.3.11 |
| vitest | ^5.1.2 | 5.1.2 |
| jsdom | ^31.1.0 | 31.1.0 |
| @vue/test-utils | ^2.6.0 | 2.6.0 |
| @vue/tsconfig | ^0.9.1 | 0.9.1 |
| @types/node | ^24.13.3 | 24.13.4 |

`package.json` declares no `engines`. The locked packages accept these Node
versions:

| Package | Node versions |
| --- | --- |
| jsdom 31.1.0 | ^22.22.2, ^24.15.0 or >=26.0.0 |
| vitest 5.1.2 | ^22.12.0, ^24.0.0 or >=26.0.0 |
| vite 8.3.0, rolldown 1.2.8, @vitejs/plugin-vue 6.0.8 | ^20.19.0 or >=22.12.0 |

Together: Node 22.22.2 or later 22.x, 24.15.0 or later 24.x, or 26 and later.

| Node line | Status on 2026-12-10 | End of life |
| --- | --- | --- |
| 26 ("Lithium") | active LTS since 2026-10-28; maintenance from 2027-10-20 | 2029-04-30 |
| 24 | maintenance since 2026-10-20 | 2028-04-30 |
| 22 | maintenance | 2027-04-30 |

Source: the Node.js release schedule,
<https://github.com/nodejs/Release/blob/main/schedule.json>. The npm version
that comes with the Node 26 release used is **unverified**.

## OpenWEC

| Item | Value |
| --- | --- |
| Version | v0.3.0 |
| Image | `ghcr.io/cea-sec/openwec@sha256:8b9733e46f49302cc366533f026945715d9f40f5c257ceaa00368fe096473ab7` |
| Revision | `0724f7300a277f2076b553f7a81bea7682d98a7b` |
| Platform | linux/amd64 only: the digest names a single-platform image, so the `openwec` service needs an x86-64 host or emulation |
| Licence | GPL-3.0 |

The digest, revision, version label and platform were checked against the
registry on 2026-12-10, and the `v0.3.0` tag in the upstream repository
points at the same revision. v0.3.0 (2024-09-07) is still the newest tag and
release there. A support window for OpenWEC was not found: **unverified**.

The pin is deliberate. `docker-compose.yml` explains that later versions
migrate `openwec_db` on start and rename a field the bridge reads; change it
together with the bridge's golden test
(`openwec/tests/fixtures/openwec-0.3.0.ndjson`).

## Base image

Both images are built `FROM python:3.13-slim`, by tag. The tag is **not yet
pinned by digest** (`docs/RELEASE-CHECKLIST.md`, "Pin image digests"), so a
rebuild picks up new Python 3.13 patch releases and Debian updates. The
Debian release under the tag on a given date is **unverified**. CI runs the
Linux helper end-to-end tests in the same image.

## Deployment requirements

From `docs/CONFIGURATION.md`, "First run":

| Tool | Minimum | Needed for |
| --- | --- | --- |
| Docker Engine | 25 | the image healthcheck's `--start-interval` |
| Docker Compose | 2.26 | `docker-compose.release.yml` mounts certificate subpaths; older Compose needs the no-subpath override. 2.26 also covers the optional `.env` (`env_file.required`); restarting OpenWEC with a recreated bridge needs 2.17 |

## What the generated scripts expect on endpoints

| Item | Expectation | Where |
| --- | --- | --- |
| Windows PowerShell | 5.1 is the target. Every generated script is ASCII, and the parse test, which runs with PowerShell 7, rejects syntax that only PowerShell 7 accepts | `backend/tests/test_powershell_renders.py` |
| Sysmon | 15 or later, product "Sysinternals Sysmon", signed by Microsoft; a copy that fails this check is not run | `backend/app/windows_helper.py` |
| Sysmon configuration | SwiftOnSecurity sysmon-config source version 74, schema 4.50 (the file asks for Sysmon 13 or later) | `backend/app/data/SYSMON-PROVENANCE.md` |
| TLS for web requests | the scripts enable TLS 1.2 for their web requests | `backend/app/windows_helper.py` |
| Windows versions | **unverified**: which Windows and Windows Server releases are supported (Server 2016 included or not) is still open | |
| Linux | systemd with `python3` and `journalctl`; the distro matrix is in `docs/LINUX-HELPER.md` | `docs/LINUX-HELPER.md` |

## CI

`.github/workflows/ci.yml` pins its actions by commit:

| Action | Release | Commit |
| --- | --- | --- |
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| actions/setup-python | v7.1.0 | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` |
| actions/setup-node | v7.2.0 | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` |

Jobs run on `ubuntu-latest`, which moves to newer Ubuntu releases over time.
