# Linux Helper

`GET /api/v1/config/linux-helper` (also `/api/v1/helper/linux`) generates a
self-contained bash script that configures a Linux machine to forward telemetry
to an Event Horizon collector. The script is deterministic for a given
collector address, token, profile, and URL scheme.

The helper is **distro-aware**. It reads `/etc/os-release` and classifies the
host before changing anything.

## Modes

### `full` — Debian / Ubuntu and derivatives

Used automatically when `ID` or `ID_LIKE` is `debian` or `ubuntu` (Debian,
Ubuntu, Linux Mint, Pop!_OS, elementary, Kali, Raspbian, Devuan, …).

1. Persists the journal (`Storage=persistent`, 10G cap, sane rate limits).
2. Installs **snoopy** and enables its `/etc/ld.so.preload` hook through the
   package's debconf switch (or, if that does not add it, by adding the line
   itself), so command executions are logged.
3. Enables auditd when it is installed but neither active nor enabled, and
   records that it did so (see [auditd side effect](#auditd-side-effect)).
4. Installs `eventhorizon-ship-journal.service` and the shipper under
   `/opt/event-horizon-linux`.
5. Verifies end to end (see below).

### `journald-only` — Arch / CachyOS / Fedora / RHEL and any other systemd distro

Selected automatically on non-Debian hosts, or explicitly with
`--journald-only`:

```bash
sudo bash event-horizon-configure-linux.sh --journald-only
```

It does **not** run `apt-get`, `dpkg`, `dpkg-query`, `debconf-set-selections`,
or `dpkg-reconfigure`. It keeps journald persistence and the shipper; snoopy is
skipped and the script prints that command-line/exec logging is unavailable.
It still applies the auditd rule below when `auditctl` is installed.

The shipper itself is distro-agnostic: it needs only `python3`, `journalctl`,
and systemd.

## auditd side effect

Both modes inspect auditd when the `auditctl` binary is present:

| State found | Action |
| --- | --- |
| `auditd` active | left alone, reported as already active |
| `auditd` enabled but not running | left alone, reported as already enabled |
| installed, neither active nor enabled | **enabled and started**; `AUDITD_ENABLED_BY_US=1` is written to `/var/lib/event-horizon-linux/install-state` |

`--uninstall` disables and stops auditd **only** when that marker is present.
If auditd was already active or enabled before the install, uninstall leaves it
alone. On a host where auditd is installed but deliberately kept disabled,
running the helper will turn it on; mask it (`sudo systemctl mask auditd`) or
remove the package first if that is not wanted.

## Distro matrix

| Distro family | Examples | Mode | snoopy | package manager touched |
| --- | --- | --- | --- | --- |
| Debian | Debian, Ubuntu, Linux Mint, Pop!_OS, Kali, Raspbian, Devuan | `full` | yes | `apt-get` / `dpkg` |
| Debian (opt-out) | any of the above with `--journald-only` | `journald-only` | no | none |
| Arch | Arch, CachyOS, EndeavourOS, Manjaro | `journald-only` | no | none |
| Fedora / RHEL | Fedora, RHEL, Rocky, AlmaLinux, CentOS Stream | `journald-only` | no | none |
| Other systemd | openSUSE, Alpine+systemd, … | `journald-only` | no | none |

On Arch, the AUR package named `snoopy` is an unrelated graph tool; the
command-logging `snoopy` is packaged as `snoopy-logger` (or built upstream).
The helper deliberately does not attempt either.

## What snoopy does and does not see

Snoopy writes one line per dynamically linked `exec` through
`/etc/ld.so.preload`. Each line carries the user, working directory, and the
full command line — the closest Linux equivalent to Windows 4688 process
creation.

It does **not** see:

- **Statically linked binaries.** They never consult the dynamic loader, so
  `libsnoopy.so` is never loaded.
- **Confined snap applications.** Snap confinement uses its own mount/runtime
  environment; the host preload hook does not apply inside the snap.
- **Commands run inside containers** unless the container shares the host's
  `/etc/ld.so.preload` and library path (most do not).
- **File, registry, or network activity.** Snoopy is exec-only; use auditd,
  eBPF, or a network sensor for those.

Journald without snoopy still captures authentication (sshd/sudo/PAM), systemd
service lifecycle, kernel, audit, and application logs.

## Preflight and safety

Before any mutation the script checks, in order:

1. **Privileges** — root, or `sudo -n true` succeeds. If a terminal is attached
   and sudo needs a password, it prompts once with `sudo -v`; in a
   non-interactive pipeline it aborts and asks you to run as root.
2. **Tools** — `python3`, `systemctl`, `journalctl`, `grep`, `sed`, `tee`,
   `cat`, `install`, `mktemp`, `mkdir`, `chmod`, `rm`, `cp`, `date`, `logger`,
   `sleep`, `uname`, `awk`, `head`. In full mode also `apt-get`, `dpkg-query`,
   `dpkg`, and (when the preload hook is missing) `debconf-set-selections` /
   `dpkg-reconfigure`.
3. **Package manager** — only in Debian full mode.
4. **Collector reachability** — `GET <collector>/api/v1/health` must return
   2xx.
5. **Ingest key** — a probe lookup for a random id, which needs the ingest
   token/key and only reads. If the collector rejects it, an interactive run
   (a terminal is attached) prints how to mint and copy a key in the Event
   Horizon UI, prompts for the pasted key, verifies it, and continues. A
   non-interactive run prints the same instructions and exits with code 3,
   before the journald, snoopy and auditd changes.
6. **Self-ingest** — the collector host is resolved and compared with this
   machine. Loopback (`127.0.0.1`/`::1`/`localhost`), this machine's hostname
   or FQDN, any local interface address, and the kernel's `local` route all
   count as "this is the collector", and the script refuses unless `--force`
   is given. A name-only comparison is not enough: the collector is normally
   addressed by IP or by a DNS alias, which need not match the machine's own
   hostname.

If any preflight item fails, the script exits **before changing anything**.

### Capturing the run log

If you capture the output with `tee`, do not pipe the script into it directly:
the pipeline's status is `tee`'s status, so a failed install looks successful.
Keep the script's own exit code:

```bash
sudo bash event-horizon-configure-linux.sh 2>&1 | tee setup.log; echo "exit=${PIPESTATUS[0]}"
```

`${PIPESTATUS[0]}` is the script's status (`PIPESTATUS` is a bash array; the
documented invocation is bash). If you do not need the log, drop `| tee` and
check `$?` directly.

### Two records: install state and rollback snapshot

The first change after preflight is creating `/var/lib/event-horizon-linux`
(0700). It holds two separate records:

- **`install-state`**: the host as the first install found it, for
  `--uninstall`. It is append-only: a key is written once, by the first run
  that sets it, and later runs never rewrite it. Keys:
  `JOURNALD_BACKUP` (the backup of `journald.conf` made before the first
  change), `JOURNALD_HAD_FILE`, `AUDITD_ENABLED_BY_US`, `SNOOPY_PKG_BY_US`,
  `SNOOPY_PRELOAD_BY_US` and `JOURNAL_DIR_BY_US`. The journald backup
  (`/etc/systemd/journald.conf.eh-backup.<UTC timestamp>`) is made only once.
- **`rollback/`**: the host as *this* run found it, taken at the start of
  every run: copies of `journald.conf`, the unit, the env file, the shipper
  and `install-state`, whether the shipper was enabled and running, and a
  list of what the run adds as it adds it (auditd enabled, snoopy installed,
  preload line added, `/var/log/journal` created). It is removed when the run
  succeeds.

If the install does not complete, the `EXIT` trap rolls back from the
snapshot: it puts the files back byte for byte (or removes them when they did
not exist), enables and restarts the shipper again if it was running before,
undoes only what this run added (snoopy's preload line first, then
`apt-get purge snoopy`, which also drops the debconf answer; auditd), and
restores `install-state`. A failed second run therefore leaves a working
first install as it was. Every rollback step that fails is reported, and the
run ends with "rollback incomplete: N step(s) failed" and a non-zero exit. A
`/var/log/journal` this run created is left in place with a note (removing it
deletes stored logs). If a snapshot is still there when a run starts, the
previous run was killed: the script says so and rolls it back first. The
uninstall command is printed on failure as well.

A re-run restarts the shipper, so it loads the new code and env file.

## Permissions

- `/etc/eventhorizon-linux.env` is created with `umask 077` and installed mode
  `0600`.
- The unit uses `StateDirectory=event-horizon-linux`,
  `StateDirectoryMode=0700`, and `UMask=0077`.
- The cursor and install state live in `/var/lib/event-horizon-linux` (0700).

## End-to-end verification

The script does not trust "the service is running":

1. It posts a synthetic onboarding event with an ISO timestamp,
   `fields.priority = "6"`, and `event_id = 9001` (outside the 0–7 range that
   used to be misread as a syslog priority), then reads it back from the
   collector and asserts the stored level is `info` and the timestamp is
   populated.
2. It writes a real journal line with
   `logger -t eventhorizon-onboarding "probe <uuid>"`, asks the shipper to
   flush immediately (`SIGHUP`, falling back to a restart), and polls the
   collector for that probe UUID for up to 30 seconds. It asserts the stored
   level is `info` and the timestamp is non-empty, and prints how long delivery
   took. A probe that does not arrive is tried twice more, each time with a
   fresh UUID.

The read-back uses the ingest token on a narrowly scoped probe lookup: only an
onboarding event of this host (provider `eventhorizon-onboarding` or
`eventhorizon-setup`, or an onboarding channel) whose message contains the
exact UUID is returned, with its id, level, timestamp, event ID and message.
It is not a general event-read API.

The verification helpers get the token through their environment only, set
in a subshell that ends with them (`export EH_COLLECTOR_TOKEN=...; exec
python3 ...`). It is never on a command line, where `ps`, `/proc` and snoopy
would show it, and it is not left exported for the rest of the script, in
bash or POSIX mode. Temporary files, one of which holds the token until the
env file is installed, are removed on every exit.

## The shipper

- Tails `journalctl -o json -f`. On a fresh install it records the cursor of
  the newest journal entry at once and follows after it, without replaying
  journal history; a restart before the first successful post resumes there
  instead of skipping ahead. Otherwise it resumes after the last cursor the
  collector accepted.
- Applies back-pressure instead of dropping events. While a batch is held it
  takes no new lines; its reader queue is bounded, so `journalctl` then blocks
  and the journal itself is the buffer. Only journald's own size limits
  (`SystemMaxUse`) can remove entries during a long outage; that cannot be
  prevented, only kept large. The cursor moves only past events the collector
  accepted or that a placeholder replaced (below). The collector stores every
  event it receives, so a batch that is sent again (for example after a
  timeout whose answer was lost) may be stored twice.
- Classifies every answer, so a long outage loses nothing and no single
  entry can stop the stream:

  | Answer | What the shipper does |
  |---|---|
  | 2xx | Done. Events the reply lists as `rejected` are logged with their cursors and not retried. |
  | 401, 403 | The token is wrong. Holds everything, retries and logs once a minute, and never splits, probes or replaces. The journal keeps the events until the token is fixed. |
  | 413 | Splits the batch at once. A single event that is still too large is sent with its message cut to 64 KiB, without its raw journal entry, and marked `"truncated": true`. An event over 256 KiB is cut the same way before it is first sent, so size alone cannot hold the stream. |
  | Anything else | Retries the same batch with backoff (1 s, doubling to 60 s, with jitter), honouring `Retry-After` up to 60 s. After three failures in a row the batch is split in halves and the halves are retried separately; that only narrows down the entry that fails and drops nothing. |

  An entry that fails on its own is handled by the kind of failure.

  - **Refused** (400, 422 and other 4xx except 401, 403, 408 and 429; 500;
    501) three times in a row: a placeholder replaces it.
  - **Throttling or busy** (408, 429, 503, a 502 or 504 that carries
    `Retry-After`, and any other 5xx not named here): only ever a reason to
    wait. It never counts toward replacing the entry, and it starts every
    count over.
  - **No answer** (no reply within 10 s, or a reset), or a 502 or 504 without
    `Retry-After`, five times in a row: the shipper sends a content-free
    probe, a placeholder marked `"probe": "true"`. If the collector refuses
    the probe or fails on it as well, the trouble is collector-wide: the
    entry is kept and retried, and nothing is dropped. If the collector
    accepts the probe and the entry fails the same way right after, that is
    one round of evidence that its content is the cause. Only after three
    such rounds, one minute and then two minutes apart, does a placeholder
    marked `"poison": "true"` replace it; the shipper logs an `ALERT` line,
    and the heartbeat reports it (below). A success, a refusal or a
    throttling answer in between starts the count over.

  A placeholder carries none of the entry's content: only the unit, the
  cursor, the entry's size in bytes and the last HTTP status (`0` for no
  answer) in `fields`, with `fields.placeholder` set to `"true"`, and
  journald's receive time as its timestamp. Its provider is
  `eventhorizon-shipper` and its level `warning` (`info` for a probe). Probes
  are stored like any event. The entry stays in the host's journal;
  `journalctl --no-pager -o verbose --cursor='<cursor>' | head -n 40` shows
  it. If the collector does not accept the placeholder itself, nothing is
  replaced and the entry is held.
- Flushes when the buffer reaches `EH_BATCH` (50) **or** every `EH_INTERVAL`
  seconds (2 by default), and on `SIGTERM`. A quiet host therefore still
  ships, and shutdown persists the cursor. `SIGHUP` forces an immediate flush.
- Filters its own unit (`eventhorizon-ship-journal.service`) so the shipper
  does not ingest its own log chatter.
- Sends a heartbeat every 60 seconds so the computer stays online when the
  journal is quiet. The heartbeat carries `shipper_state`: `"stalled"`, with
  `stalled_since` (UTC), while any entry is held; `"isolated_poison"`, with
  `poison_cursor`, after an entry was replaced as poison, until one heartbeat
  carrying it is accepted (during a stall the state stays `"stalled"` and
  `poison_cursor` is added); otherwise `"ok"`. The shipper logs each change
  of state.
- Host metadata is best-effort and distro-neutral: the primary-route address
  (`ip -4 route get 1.1.1.1`), then `hostname -I` (stderr suppressed), then
  `hostname -i`, then `socket.gethostbyname`. On CachyOS `hostname -I` is not
  available; the other sources fill the gap.
- Envelope fields: `source_type=linux_journald`, `os=linux`, unit,
  syslog identifier, comm, exe, uid, gid, priority, IP, OS version, and agent
  version (shipper + snoopy when present).

## Uninstall

```bash
sudo bash event-horizon-configure-linux.sh --uninstall
```

The uninstall path does not need the collector to be reachable. It:

1. Reads `install-state`, then stops and disables
   `eventhorizon-ship-journal.service` and removes the unit, the env file and
   `/opt/event-horizon-linux`.
2. On Debian, removes what `install-state` records as the helper's own: the
   `libsnoopy` line in `/etc/ld.so.preload` first, then the `snoopy` package
   (`apt-get purge`). A snoopy that was there before the first install stays,
   and so does one installed by an older helper version that kept no record;
   the script prints how to remove it.
3. Reverts auditd **only if** `install-state` says this helper enabled it.
4. Restores `/etc/systemd/journald.conf` from the backup made before the
   first install, verifies it is byte-identical, restarts journald, and
   removes the backup.
5. If the helper created `/var/log/journal`, prints how to remove it (that
   deletes stored logs).
6. Removes `/var/lib/event-horizon-linux` (the cursor and `install-state`).

If `install-state` names no backup (an install by an older script), the
oldest `journald.conf.eh-backup.*` is used; if there is none, journald.conf is
left untouched and the script says so.

## Troubleshooting

### `debconf-set-selections: command not found`

You are on a non-Debian host (Arch/CachyOS/Fedora) running an **old** helper
script. Re-download the script from the current collector. The fixed script
detects the distro and uses journald-only mode; it never calls debconf outside
the Debian `full` branch. As a workaround on the old script, edit it and set
the snoopy step aside, or install the shipper manually.

### `hostname -I` fails / `ip_address` is empty

`hostname -I` is a Debian/net-tools extension. Current shippers first take the
source address of the default route (`ip -4 route get 1.1.1.1`), then try
`hostname -I` with its stderr suppressed, `hostname -i`, and
`socket.gethostbyname(socket.gethostname())`, skipping loopback addresses. If
all four fail, the host has no resolvable IPv4 address; check `ip -4 addr`.

### No events until the buffer flushes

The shipper batches. It posts when 50 events have accumulated **or** every
`EH_INTERVAL` seconds (2 by default), so a single line can take up to ~2
seconds plus the collector round trip. The onboarding probe forces a flush with
`SIGHUP`; a manual check is:

```bash
sudo systemctl status eventhorizon-ship-journal
sudo journalctl -u eventhorizon-ship-journal -n 30
```

### A manual `logger` probe never reaches the collector

`logger -t <tag> "msg"` at the default info priority, run from an interactive
shell, has no systemd unit of its own: journald attributes the entry to
`session-<n>.scope`. The collector's noise filter treats units whose name
starts with `session-` as housekeeping and drops them at info level, so the
line can be ingested and stored as nothing even when the shipper is healthy.
The rule never drops a security event logged from a session: `sudo`, `su`,
password and account changes (`passwd`, `useradd`, `usermod`, `gpasswd` and
the like) and snoopy's command lines are always kept.

Use warning priority, which is always kept, and a stable identifier:

```bash
logger -p user.warning -t eventhorizon-test "probe $(date -Is)"
journalctl -t eventhorizon-test -n 3
```

Warning and above (`user.warning`, `user.err`, `user.crit`, …) are never
filtered. If you want a stable *unit* name rather than a syslog identifier,
run the probe in a transient unit:

```bash
sudo systemd-run --unit=eh-test --wait logger -p user.warning -t eventhorizon-test "probe $(date -Is)"
sudo journalctl -u eh-test -n 3
```

The entry then carries `_SYSTEMD_UNIT=eh-test.service` instead of a per-login
scope, so it is easy to select and stable across runs.

### Fewer events than journal lines

The collector stores every event it receives: it does not collapse or
deduplicate repeated events. Only explicit, content-specific drop rules filter
known noise (the info-level `session-*.scope` entries described above are one
of them). If events are missing, look for failed posts in the shipper's own
log:

```bash
sudo journalctl -u eventhorizon-ship-journal -n 30
```

### The collector rejects the install preflight

`GET <collector>/api/v1/health` must return 2xx from the target host. Check DNS,
firewall, the collector port, and (for HTTPS) certificate trust. The script and
the shipper verify HTTPS against the host's system trust store and do not
install the collector CA: for a collector that serves its own certificate, add
the CA from `GET /api/v1/config/ca-cert` to the host's trust store first. The
script aborts before changing anything, so it is safe to retry.

### The collector rejects the ingest key

Preflight sends a read-only probe lookup with the script's embedded ingest
key. If the collector answers 401/403, nothing on the host has been changed
yet, and the script offers to replace the key without a new download:

- **Interactive terminal** (`sudo bash eventhorizon-configure-linux.sh`): it
  prints the instructions to open **Linux Helper → Generate Script** (which
  mints a new key) and **Ingest keys → Show → Copy** in the Event Horizon UI,
  then prompts `Paste the ingest key (blank to abort):`. Paste the full key.
  The script rejects characters outside `A-Z a-z 0-9 . _ ~ + / = -`, re-runs
  the probe, and asks again if the collector still answers 401/403. Once it is
  accepted, the normal install writes the key to
  `/etc/eventhorizon-linux.env` (mode 0600) and restarts
  `eventhorizon-ship-journal.service`; a re-run on an already-installed host
  switches it to the new key. A blank line aborts with nothing changed.
- **No terminal** (automation, or `bash < event-horizon-configure-linux.sh`):
  it prints the same instructions and exits with code 3 without reading stdin
  and without changing anything. Run the script interactively, or download a
  new script while signed in.
- **A script generated while signed out** (no embedded token when the
  collector requires one) takes the same prompt. Without a terminal it exits
  with code 3 before preflight; with a terminal, paste a key there too.
- **The systemd shipper never prompts.** It has no terminal; on a later
  401/403 it holds the events, logs `shipper stalled: the collector rejected
  the ingest token`, and retries once a minute. Re-run the script to update
  the env file (or generate and run a new script).

### Self-ingest

If you run the helper **on the collector host**, the host's journal is shipped
back into the collector's own database. The shipper filters its own unit, but
the rest of the host journal (Docker, sshd, kernel, …) will appear as events.
The script refuses this unless `--force` is given, and it decides from network
identity rather than name alone: it resolves the collector host and refuses
when the result is loopback, this machine's hostname/FQDN, or one of this
machine's interface addresses. Prefer enrolling endpoints instead.

## Configuration

The generated script embeds:

- `COLLECTOR_BASE` — the scheme, host and port of `WELC_PUBLIC_URL`, with the
  port written out (`https://events.example.com:443`). While
  `WELC_PUBLIC_URL` is unset, the endpoint answers 409 instead of a script.
- `COLLECTOR_TOKEN` — the ingest token, embedded only for authenticated (or
  open-mode) helper requests. This is the shared `WELC_INGEST_TOKEN`, or the
  per-machine key when the request carries `?key_id=<id>` (the Linux Helper
  page mints one with `POST /api/v1/config/ingest-keys` before generating the
  script). The token is written to the env file mode 0600. The script itself
  then still contains it: a successful install ends by asking you to delete the
  script.
- `TOKEN_REQUIRED` — `1` when the collector requires an ingest token (the
  shared token is set or any per-machine key is accepted). The helper response
  reports the same value as `token_required` to every caller, with
  `token_delivery: embedded`. A script downloaded without the token from a
  collector that requires one prompts for a pasted key when a terminal is
  attached; without a terminal it exits with code 3 before preflight and
  changes nothing. Sign in and download it again, or paste a key from the UI.
- The profile chosen on the Linux Helper page. `investigate` also edits
  `/etc/snoopy.ini` in full mode (`snoopy.syslog_priority = LOG_INFO`,
  `snoopy.filter_chain = exclude_spawns_of:snoopy`); `baseline` leaves
  snoopy's configuration alone. Neither rollback nor `--uninstall` restores
  that file.

### Per-machine ingest keys

Generating a Linux script while signed in mints a new per-machine key
(`ehk_...`) and embeds it in the script instead of the shared token. After the
first ingest from the host, the collector records that host's name against the
key (visible in the Linux Helper key list). Deleting a key removes it from the
accept list immediately; while ingest auth is required any machine still
presenting it gets `401`. Rotate by deleting the old key and downloading a new
script. Keep `WELC_INGEST_TOKEN` set while the native WEF bridge or
shared-token forwarders exist: when keys are accepted without it, every
ingest forwarder needs a credential (and deleting the last key with no env
token reopens ingest).

The Linux Helper page warns when Linux computers have no per-machine key
recorded: those hosts need their script re-generated and re-run to switch
them to a key. A newly generated script shows there as unkeyed until the host
sends its first event. Windows/WEF machines need no per-machine key — they
authenticate with their client certificate via OpenWEC on port 5986 (mutual
TLS) — but `WELC_INGEST_TOKEN` must stay set for the bridge.

Shipper tuning can be done in the env file:

```ini
EH_COLLECTOR_URL=...
EH_COLLECTOR_TOKEN=...
EH_BATCH=50
EH_INTERVAL=2.0
EH_HEARTBEAT=60
```

Then `sudo systemctl restart eventhorizon-ship-journal`. Running the helper
again rewrites the env file with only the URL and the token, so add the
tuning lines again after a re-run.

Distro-specific helper behavior is covered in the UI (`Linux Helper` page) and
in `docs/CONFIGURATION.md`.
