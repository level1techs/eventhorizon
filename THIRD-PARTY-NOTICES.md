# Third-party notices

Event Horizon is licensed under the GNU General Public License, version 2 or
(at your option) any later version (GPL-2.0-or-later); see `LICENSE`. This
file lists the third-party software it ships, builds on, or works with, and
the terms each comes under. Licences of packages are read from their own
metadata: the installed Python packages and `frontend/package-lock.json`.

## OpenWEC (GPL-3.0): a separate program, not part of this repository

`docker-compose.yml` runs the upstream OpenWEC image, unmodified, pinned by
digest:

```
ghcr.io/cea-sec/openwec@sha256:8b9733e46f49302cc366533f026945715d9f40f5c257ceaa00368fe096473ab7
```

That digest is OpenWEC v0.3.0, built from revision
`0724f7300a277f2076b553f7a81bea7682d98a7b`; the image's own labels say so and
declare the licence as GPL-3.0.

- Source: <https://github.com/cea-sec/openwec> (tag `v0.3.0`)
- Licence: GNU General Public License, version 3
  (<https://github.com/cea-sec/openwec/blob/main/LICENSE>)

This repository copies none of OpenWEC's code and does not redistribute its
image: `docker compose` pulls it from the upstream registry. OpenWEC runs in
its own container and talks to the bridge over TCP. The repository provides
only the files OpenWEC reads at run time (`openwec/openwec.conf.toml`, the
subscription in `openwec/conf/`) and a wrapper script for its entrypoint
(`openwec/entrypoint.sh`). The bridge's test fixture
(`openwec/tests/fixtures/openwec-0.3.0.ndjson`) holds made-up events written
for this project in OpenWEC's JSON output format.

## Sysmon (Microsoft Sysinternals): downloaded at run time, not redistributed

No Sysmon binary is in this repository. When Sysmon is missing, or a local
copy fails its check, the generated Windows setup script, and the laptop
script with `-Configure`, download it from Microsoft
(`https://download.sysinternals.com/files/Sysmon.zip`), check its Microsoft
signature, and install it with `Sysmon64.exe -accepteula`.

`-accepteula` accepts the Sysinternals Software License Terms on the
machine's behalf. **Running these scripts therefore accepts Microsoft's
licence for Sysmon.** Read the terms before you run them:
<https://learn.microsoft.com/en-us/sysinternals/license-terms>.

## Sysmon configuration (CC BY 4.0)

| File | Content |
| --- | --- |
| `backend/app/data/sysmonconfig-export.xml` | SwiftOnSecurity sysmon-config, source version 74, byte-exact |
| `backend/app/data/sysmonconfig-hardened.xml` | The same file with added rules for LSASS process access (event 10) and raw disk reads (event 9); each change is marked `HARDENED OVERLAY` |

- Source: <https://github.com/SwiftOnSecurity/sysmon-config>, commit
  `1836897f12fbd6a0a473665ef6abc34a6b497e31`
- Licence: Creative Commons Attribution 4.0 International
  (<https://creativecommons.org/licenses/by/4.0/>), as the header of both
  files states. The upstream repository has no separate licence file; that
  header is its licence statement. The attribution is kept verbatim in both
  files, and the hardened file's header says it is modified.
- Provenance, hashes and the exact changes: `backend/app/data/SYSMON-PROVENANCE.md`

These two files are under CC BY 4.0, not under this project's licence. The
collector serves them to endpoints at `GET /api/v1/config/sysmon-config`.

## Fonts (SIL Open Font License 1.1)

| Font | Copyright | Files |
| --- | --- | --- |
| Inter | Copyright (c) 2016 The Inter Project Authors (<https://github.com/rsms/inter>) | `frontend/public/fonts/inter-*.woff2` |
| Montserrat | Copyright 2024 The Montserrat.Git Project Authors (<https://github.com/JulietaUla/Montserrat.git>) | `frontend/public/fonts/montserrat-*.woff2` |

The build-and-copy step puts the fonts in `backend/static/fonts/`. The full
licence texts ship with them, in `frontend/public/fonts/licenses/` and
`backend/static/fonts/licenses/` (`Inter-OFL.txt`, `Montserrat-OFL.txt`).
Neither licence declares a Reserved Font Name.

## Python packages

The collector image installs `backend/requirements.txt`. Its direct
dependencies are pinned exactly; the packages they depend on are resolved
when the image is built, so a later build can install newer versions of
those. The versions below were installed in the reference environment on
2026-12-10, and the licences come from each package's metadata.

| Package | Version | Licence | |
| --- | --- | --- | --- |
| aiosqlite | 0.20.0 | MIT | pinned |
| annotated-types | 0.8.0 | MIT | |
| anyio | 4.16.0 | MIT | |
| certifi | 2026.11.20 | MPL-2.0 | |
| cffi | 2.1.1 | MIT-0 | |
| click | 8.5.1 | BSD-3-Clause | |
| cryptography | 51.0.1 | Apache-2.0 OR BSD-3-Clause | pinned |
| fastapi | 0.116.1 | MIT | pinned |
| h11 | 0.16.0 | MIT | |
| httpcore | 1.0.9 | BSD-3-Clause | |
| httptools | 0.9.0 | MIT | |
| httpx | 0.28.1 | BSD-3-Clause | pinned |
| idna | 3.21 | BSD-3-Clause | |
| pycparser | 3.12 | BSD-3-Clause | |
| pydantic | 2.13.4 | MIT | pinned |
| pydantic-core | 2.46.4 | MIT | |
| pydantic-settings | 2.10.1 | MIT | pinned |
| python-dotenv | 1.2.4 | BSD-3-Clause | |
| python-multipart | 0.0.18 | Apache-2.0 | pinned |
| PyYAML | 6.0.4 | MIT | |
| sse-starlette | 2.2.1 | BSD-3-Clause | pinned |
| starlette | 0.47.3 | BSD-3-Clause | pinned |
| typing-extensions | 4.16.0 | PSF-2.0 | |
| typing-inspection | 0.4.5 | MIT | |
| uvicorn (with the `standard` extras) | 0.35.0 | BSD-3-Clause | pinned |
| uvloop | 0.24.0 | MIT OR Apache-2.0 | |
| watchfiles | 1.3.0 | MIT | |
| websockets | 17.4 | BSD-3-Clause | |

uvloop ships both licence texts; its metadata names only the MIT licence.
Some packages contain compiled code from other projects, under those
projects' licences; for example httptools includes llhttp and http-parser
(both MIT). Every installed package carries its licence files in its
`.dist-info` directory.

The bridge image installs only `openwec/requirements-bridge.txt`: httpx
0.28.1 (pinned) and the packages it needs, anyio, certifi, h11, httpcore,
idna and typing-extensions, under the licences listed above.

## Frontend packages

### Shipped in the web UI bundle

`backend/static/assets/` contains, minified, code from these packages. The
minified files carry no licence comments, so this section is their notice.

| Package | Version | Licence | Copyright |
| --- | --- | --- | --- |
| vue, @vue/runtime-dom, @vue/runtime-core, @vue/reactivity, @vue/shared | 3.5.42 | MIT | Copyright (c) 2018-present, Yuxi (Evan) You |
| vue-router | 4.6.4 | MIT | Copyright (c) 2019-present Eduardo San Martin Morote |
| vite (module preload helpers) | 8.3.0 | MIT | Copyright (c) 2019-present, VoidZero Inc. and Vite contributors |
| @vitejs/plugin-vue (component export helper) | 6.0.8 | MIT | Copyright (c) 2019-present, Yuxi (Evan) You and Vite contributors |

The MIT licence, which applies to each of them with the copyright line
above:

```
The MIT License (MIT)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

### Build and test tools (not shipped)

`frontend/package.json` declares these development dependencies; they build
and test the web UI and are not part of the bundle.

| Package | Version (lockfile) | Licence |
| --- | --- | --- |
| vite | 8.3.0 | MIT |
| @vitejs/plugin-vue | 6.0.8 | MIT |
| typescript | 6.0.3 | Apache-2.0 |
| vue-tsc | 3.3.11 | MIT |
| vitest | 5.1.2 | MIT |
| jsdom | 31.1.0 | MIT |
| @vue/test-utils | 2.6.0 | MIT |
| @vue/tsconfig | 0.9.1 | MIT |
| @types/node | 24.13.4 | MIT |

The lockfile resolves 142 packages in all: 109 MIT, 12 MPL-2.0, 7 ISC,
5 BlueOak-1.0.0, 4 Apache-2.0, 3 BSD-2-Clause and 2 BSD-3-Clause. Every
package not named here is MIT:

- MPL-2.0: lightningcss 1.33.0, a dependency of vite, and its eleven
  platform packages
- BlueOak-1.0.0: glob, lru-cache, minimatch, minipass, path-scurry
- ISC: abbrev, ini, nopt, picocolors, proto-list, saxes, semver
- Apache-2.0: detect-libc, expect-type, typescript, xml-name-validator
- BSD-2-Clause: entities (two versions), webidl-conversions
- BSD-3-Clause: source-map-js, tough-cookie

## Software the scripts install from its publisher

None of these is redistributed by this project.

- **Forwarders on Windows: Winlogbeat, NXLog Community Edition and Fluent
  Bit.** The setup script can use one of them as the forwarder. It does not
  download it: the operator downloads and installs the agent from its
  publisher, and the script then writes its configuration and starts it.
  Each comes under its publisher's licence terms.
- **snoopy on Debian and Ubuntu.** The Linux script installs it with apt-get
  from the distribution's own repositories, under the distribution's
  packaging and licence.

## Base container image

Both images are built `FROM python:3.13-slim`, a Debian-based image with
CPython. An image built from this repository contains that software under
its own licences (CPython under the Python Software Foundation License; the
Debian packages as listed in `/usr/share/doc/*/copyright` inside the image).
Anyone who publishes a built image redistributes them.

## Not covered here

The Event Horizon artwork in `frontend/public/brand/` and the favicon are
Level1Techs brand assets, not third-party software; `docs/BRANDING.md` states
their terms.
