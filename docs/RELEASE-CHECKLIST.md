# Release checklist

Items to close before Event Horizon is published for other operators.

## Packaging

- [x] Add the first-party OpenWEC wrapper image (`openwec/Dockerfile`) so the
      template, entrypoint and subscription are baked in and consumers do not
      bind-mount checkout files.
- [x] Add the pull-only release compose file (`docker-compose.release.yml`):
      no `build:`, no checkout bind mount, named volumes only, certificate
      subpaths for OpenWEC and the bridge.
- [x] Add the GHCR publish workflow (`.github/workflows/release.yml`): on a
      `v*` tag (or a manual dispatch) it builds and pushes the collector,
      bridge and OpenWEC wrapper for linux/amd64 with provenance and SBOM.
- [x] Run the publish workflow for a release tag and confirm the images pull on
      a clean host. `v0.1.14` published successfully on 2026-12-12 (run
      49035906635); an anonymous `docker pull` of the collector tag and digest
      succeeds from a host with no Docker credentials. The
      `eventhorizon-bridge` and `eventhorizon-openwec` packages are still
      **private** (anonymous pulls return `unauthorized`, package pages 404), so
      they remain unconfirmed. Set those two packages to public if anonymous
      pulls are intended, then record their digests in `docs/VERSIONS.md`.
- [ ] Pin image digests. `openwec` is pinned to v0.3.0 by digest; the collector
      and bridge images are still built from this tree on the floating
      `python:3.13-slim` tag. The published first-party images follow the
      repository tag; `docs/DISTRIBUTION.md` shows how to pin them by digest in
      a deployment. `docker-compose.release.pinned.yml` pins the three
      first-party images for the current release; regenerate it per release.
- [ ] Tag a version and record it as the default `version` in
      `backend/app/config.py` (reported as `WELC_VERSION`) and as the
      `VERSION` build argument of `Dockerfile` and `openwec/Dockerfile.bridge`.
      The publish workflow derives the image tag from the git tag, so the two
      must agree.
- [ ] Pair every pushed tag with a GitHub Release entry, so the release notes
      and the announcement post have a stable page to link to. Tagging alone
      leaves the repository's Releases page empty. Do this by hand in the
      GitHub UI (Releases, "Draft a new release"); the publish workflow does
      not create release objects.
- [x] Record the first-party image names and tag policy in `docs/VERSIONS.md`.
- [x] Commit the release documentation (`docs/BENIGN-RULES.md`,
      `docs/RELEASE-CHECKLIST.md`, `docs/SENSOR-CONTRACT.md`,
      `docs/VERSIONS.md`).
- [x] Confirm the license: GPL-2.0-or-later. `LICENSE` holds the GPL-2.0
      text; `README.md` and `THIRD-PARTY-NOTICES.md` state the "or later"
      grant.

## Sanitisation

- [ ] Remove internal hostnames, IP addresses, and site-specific examples from
      docs and scripts.
- [ ] Re-run the secret scan on the release tree: `git ls-files` plus `git grep`.
- [ ] Confirm no `.env`, certificates, private keys, databases, or runtime
      `data/` directories are tracked.

## Validation

- [ ] Deploy from a clean host with empty Docker state.
- [ ] Verify first-run TLS generation, CA download, and Windows WEF enrollment.
- [ ] Verify HTTP/JSON ingest with and without `WELC_INGEST_TOKEN`.
- [ ] Verify UI login with bearer/basic auth and with `WELC_WEB_TLS=true`.

## Upgrade notes

- [x] Document the ingest-token change: only `WELC_INGEST_TOKEN` is read, and a
      legacy `/data/ingest_token` holding a token stops startup with the fix
      (`CONFIGURATION.md`, "Upgrading an existing deployment").
- [x] Document the certificate-directory migration from `./openwec/certs` to
      `${WELC_CERT_DIR_HOST:-./certs}` (`CONFIGURATION.md`, "Upgrading from
      the legacy layout").
- [ ] Rollback steps: documented in `CONFIGURATION.md`, "Upgrading and rolling
      back"; verify them on a test host.
