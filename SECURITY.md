# Security policy

Event Horizon stores security event logs and generates setup scripts that run
as Administrator or root on the machines it watches. Please report security
problems privately, so they can be fixed before they are widely known.

## Reporting a vulnerability

Do not open a public issue, discussion or pull request for a suspected
vulnerability.

Report it privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Only you and the maintainers can see
the report, and the fix can be prepared in a private fork.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

Fixes are released as a new 0.1.x version. `GET /api/v1` on a running
collector reports its version, and the container images carry it in the
`org.opencontainers.image.version` label.

Once a later minor version is released, only the latest minor version
receives security fixes.

## What to include in a report

- The version (from `GET /api/v1`), or the commit if you built from a
  checkout.
- The component: the collector API or web UI, the `tcp-bridge`, the OpenWEC
  configuration or compose wiring, or a generated script (the Windows setup
  script with its forwarder, the laptop script or the Linux script; profile;
  http or https).
- The settings that matter: `WELC_AUTH_MODE`, whether `WELC_INGEST_TOKEN` is
  set, `WELC_WEB_TLS`, `WELC_TLS_MODE`, any reverse proxy, and which ports are
  reachable from where.
- Steps to reproduce, a proof of concept or the requests involved, and the
  impact: who can do what, from where, without which credentials.
- Logs with secrets removed. Never send a real admin token, ingest token, PFX
  file or password, CA private key, LLM API key, or event data from a
  production system.
- Whether and when you plan to publish, and how you would like to be credited.

## What to expect

- An acknowledgement within 7 days.
- A first assessment within 14 days: confirmed, more information needed, or
  not a vulnerability, with the reason.
- For a confirmed problem, a fix and a release coordinated with you, aiming
  for 90 days or less from the report. A GitHub security advisory is
  published with the fix, and reporters are credited unless they prefer not
  to be.

## Deployment model and its limits

Event Horizon is built for a network you trust: one collector host running
the docker compose stack, Windows and Linux machines on the same local
network forwarding events to it, and administrators using its web UI. It is
not hardened for untrusted networks, and it is not meant to be reachable from
the internet. `docs/CONFIGURATION.md` describes every setting named below.

### Protected by default

- **Admin API and web UI.** Every `/api/v1` endpoint outside a short public
  list requires a bearer token or HTTP Basic credentials (`WELC_AUTH_MODE`).
  If no credential is configured, the collector generates a random token on
  first start and stores it, readable by its owner only, in
  `<WELC_STORAGE_DIR>/admin_token` (`/data/admin_token` under compose). The
  token is never logged, and if it cannot be stored the collector refuses to
  start rather than run with an open admin API. Only `WELC_AUTH_MODE=none`
  turns admin authentication off.
- **Public endpoints, by design.** Health (anonymous callers get only its
  status), the CA certificate, its fingerprints and the TLS summary, the
  Sysmon configuration, the Windows and Linux onboarding scripts, event
  ingest (see below), the API root, and the web UI's static files. The
  onboarding scripts contain the ingest token only for signed-in callers; the
  Windows scripts never contain it. The laptop script needs admin
  credentials. The interactive API docs are served, publicly, only with
  `WELC_API_DOCS=true`.
- **Native Windows Event Forwarding.** OpenWEC on port 5986 accepts only
  clients that present a certificate issued by the collector's client CA (or
  by the single collector CA in a legacy directory), mutual TLS. Client
  certificates are issued per machine through an admin-only endpoint.
- **CA private keys.** `ca-key.pem` and `client-ca-key.pem` stay in the
  collector's certificate directory with owner-only permissions. OpenWEC and
  the bridge receive only copies of the certificates (and, for OpenWEC, the
  server key) they need.
- **Request size.** Ingest request bodies are limited to 8 MiB. The bulk
  endpoint, which accepts gzip, applies the same limit after decompression.
- **Browser hardening.** Every response carries `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy` and a `frame-ancestors` policy. No other
  site may call the API unless `WELC_CORS_ORIGINS` allows it.
- **Credentials in URLs.** They are accepted only by the live event stream,
  which a browser cannot send headers to, and are removed from the request
  before it is written to the access log.
- **Secrets in received events.** The collector's own ingest token, admin
  token and admin password are replaced with `[redacted]` in received events
  before they are stored. This is defence in depth: encoded copies are not
  recognized.
- **LLM analysis** is off until `WELC_LLM_ENABLED` is set.
- **What the generated Windows scripts install.** Before running Sysmon they
  check its Microsoft signature, they check the Sysmon configuration against
  the SHA-256 embedded when the script was generated, and they add the
  collector server CA to the trust store only if its fingerprints match the
  ones the script carries.

### Not protected by default

- **Ingest is open unless `WELC_INGEST_TOKEN` is set.**
  `POST /api/v1/events/ingest` and the bulk endpoints (`/api/v1/events/_bulk`,
  `/_bulk`) accept events from anyone who can reach the collector's port.
  Anyone on the network can submit forged events, which then appear in
  searches, analyses and findings. With the token set, these endpoints
  require `Authorization: Bearer <token>`; compose passes the same token to
  the native WEF bridge.
- **Web TLS is optional and off by default.** Unless `WELC_WEB_TLS=true` or a
  TLS reverse proxy is in front, the web UI, the API, sign-in credentials,
  ingest tokens, events and downloaded scripts cross the network in plain
  text. Port 5986 (native WEF) always uses TLS.
- **Listening addresses.** Ports 8000 and 5986 are published on every
  interface unless `WELC_BIND_ADDRESS` or `WELC_WEF_BIND_ADDRESS` restricts
  them.
- **Sign-in attempts are not rate limited.** The generated token has 256 bits
  of randomness; a password set with `WELC_ADMIN_PASSWORD` should be long and
  random.
- **Data at rest is not encrypted.** The SQLite database in the
  `eventhorizon_data` volume holds raw event messages, which routinely contain
  command lines, PowerShell script blocks and user names. The generated admin
  token lives in the same volume.
- **Containers run as root.** The collector and bridge images set no
  unprivileged user.
- **The collector server CA is trusted machine-wide.** The native WEF setup
  script, and the laptop script over https, add the collector server CA
  (`ca.pem`) to the Windows machine's Trusted Root store. Auto mode also
  creates a separate client CA (`client-ca.pem`) that signs only per-machine
  WEF client certificates; OpenWEC is the only party that trusts it, and
  guests are not told to install it. On a fresh auto install the server CA can
  carry DNS name constraints (`WELC_TLS_CA_NAME_CONSTRAINTS`, or the reissue
  endpoint while no computers are enrolled), so a leaked server CA key can
  issue only names in that permitted DNS scope instead of any name. The
  constraints are DNS-only (Windows does not reliably enforce IP name
  constraints). A legacy single-CA directory (`client-ca.pem` absent) keeps
  the old behaviour: one unconstrained CA signs both server and client
  certificates. Whoever holds any CA private key can issue the certificates
  that CA is trusted for; protect the certificate directory like the
  collector itself.
- **Open question: Windows client-certificate presentation after the split.**
  The WEF script checks that an installed client certificate chains to the
  pinned client CA and sets `IssuerCA` to the client CA SHA-1, but Windows
  (Schannel/WEF) may also require the client CA in `LocalMachine\Root` to
  present the client certificate. The repository does not establish that;
  test on a Windows host. If a guest stops presenting its client certificate
  after the split, check whether the client CA needs to be trusted there.
- **Generated scripts run with full rights.** The Windows setup script runs
  as Administrator, the Linux script as root, and the laptop script's
  one-time configuration as Administrator. They change audit policy, Sysmon,
  WinRM and event forwarding, journald and more. Whoever controls what the
  collector serves, or can alter a download made over plain HTTP, controls
  what runs on those machines.
- **The live event stream's credential is in its URL.** Keep query strings
  for `/api/v1/events/stream` out of reverse-proxy logs.
- **LLM analysis sends events away.** When enabled, the events selected for
  analysis, messages included, go to the configured LLM endpoint. Treat model
  output as suggestions; text inside events can steer it.

### Recommended deployment

Run the collector on a network you trust, reachable only by the machines that
send events and by its administrators. Set `WELC_INGEST_TOKEN`. Serve the web
UI over TLS (`WELC_WEB_TLS=true`, or a reverse proxy as described in
`docs/CONFIGURATION.md`) and make `WELC_PUBLIC_URL` the `https://` address.
Restrict the published ports with the bind variables or a host firewall, and
keep the certificate directory and the data volume readable only by the
administrators of the collector host.

## Out of scope

- Behaviour described under "Not protected by default", unless you find a way
  around a protection that is turned on, for example ingest without the token
  while `WELC_INGEST_TOKEN` is set, admin access without credentials, or WEF
  delivery without a client certificate from the collector's client CA.
- Deployments reachable from the internet or other untrusted networks, and
  setups that run with `WELC_AUTH_MODE=none`.
- Attacks in which the attacker already holds admin credentials, or write
  access to the collector host, its Docker daemon, the certificate directory
  or the data volume: each of these already grants full control.
- Vulnerabilities in third-party software, such as OpenWEC, Sysmon, the
  forwarders the scripts configure, Python or npm packages, or the base
  image. Please report those upstream. How this project pins, configures or
  uses that software is in scope.
- LLM results that are wrong or steered by the content of events, as long as
  the output stays within the limits `docs/CONFIGURATION.md` describes.
- Denial of service by sheer volume from machines that may send events,
  missing hardening headers without a working attack, and scanner output
  without a reproducible impact.
