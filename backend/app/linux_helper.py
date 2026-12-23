"""
Linux Helper — distro-aware counterpart to the Windows Helper.

Generates a self-contained bash script that configures a Linux machine to
forward journald telemetry to an Event Horizon collector.

Two modes are supported and selected at run time from ``/etc/os-release``:

* **full** (Debian/Ubuntu and derivatives): persistent journald + snoopy
  command-execution logging + the journald shipper.
* **journald-only** (Arch/CachyOS/Fedora/RHEL and any other systemd distro):
  persistent journald + the journald shipper.  snoopy is never attempted,
  because the Debian package and its debconf switch do not exist there.
  ``--journald-only`` forces this mode on Debian-family hosts too.

The script is deliberately defensive: it checks privileges, required tools,
the distro package manager, and collector reachability *before* changing
anything, backs up journald.conf, and rolls back partial installs.  It also
supports ``--uninstall``.

The embedded shipper is distro-agnostic (python3 + journalctl + systemd).
"""
from __future__ import annotations

import textwrap

from app.helper_inputs import (
    CollectorEndpoint,
    normalize_host,
    require_embeddable_token,
    substitute_once,
)


def _sh_quote(value: str) -> str:
    """Quote a string for safe interpolation into the generated bash script."""
    text = str(value if value is not None else "")
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _clean_secret(value: str) -> str:
    """Env-file values must stay on one line."""
    return str(value or "").replace("\r", "").replace("\n", "")


# ---------------------------------------------------------------------------
# Embedded shipper (distro-agnostic python3)
# ---------------------------------------------------------------------------
SHIPPER_PY = r'''#!/usr/bin/env python3
"""Event Horizon journald -> collector shipper.

Tails the local journal as JSON and POSTs batches to the collector.  Kept
distro-agnostic on purpose: it needs only python3, journalctl, and systemd.

The buffer is flushed when it reaches EH_BATCH *or* every EH_INTERVAL
seconds, so a quiet host still ships.  SIGTERM flushes and persists the
cursor; SIGHUP forces an immediate flush (used by the onboarding probe).

Nothing read is dropped because the collector is down. Each answer is
classified (see Sender): a wrong token holds everything until it is fixed;
any other failure is retried with backoff, and a batch that keeps failing is
split in halves to narrow down the entry that fails, which drops nothing.
An entry the collector refuses (400, 422 and other 4xx, 500, 501) three
times in a row is replaced by a placeholder that names its cursor. An entry
that keeps failing transiently is checked with a content-free probe: only if
the collector accepts the probe and the entry fails again right after is it
replaced, as poison. While a batch is held no new lines are taken; the
reader queue is bounded, so journalctl blocks and the journal itself is the
buffer. Only journald's own size limits can still remove entries during a
long outage. The cursor moves only past events the collector accepted or
that a placeholder replaced.
"""
import email.utils
import json
import os
import queue
import random
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

COLLECTOR_URL = os.environ.get("EH_COLLECTOR_URL", "")
COLLECTOR_TOKEN = os.environ.get("EH_COLLECTOR_TOKEN", "")
HOSTNAME = os.uname().nodename
BATCH = max(1, int(os.environ.get("EH_BATCH", "50")))
INTERVAL = max(0.2, float(os.environ.get("EH_INTERVAL", "2.0")))
HEARTBEAT_SECONDS = max(5, int(os.environ.get("EH_HEARTBEAT", "60")))
CURSOR_FILE = "/var/lib/event-horizon-linux/cursor"
SELF_UNIT = "eventhorizon-ship-journal.service"
# Lines read from journalctl but not yet taken: the reader blocks beyond this.
QUEUE_LINES = max(200, BATCH * 4)
MAX_BACKOFF = 60.0
MAX_MESSAGE = 65536
# A wrong token: retry (and log) about once a minute.
AUTH_BACKOFF = 60.0
LOG_EVERY = 60.0
# Failures in a row of a batch before it is split in halves; refusals in a
# row of one entry before a placeholder replaces it; transient failures in a
# row of one entry before the content-free probe.
CHUNK_FAILURES = 3
ENTRY_REFUSALS = 3
ENTRY_TRANSIENTS = 5
AUTH_STATUSES = (401, 403)
# Rounds of "probe accepted, then the entry failed again" before an entry is
# treated as poison, and the wait between rounds (doubling, within bounds).
POISON_ROUNDS = 3
ROUND_DELAY_MIN = 60.0
ROUND_DELAY_MAX = 300.0
# An event larger than this, serialized, is shortened before it is first sent.
MAX_SEND = 262144

# Set by SIGTERM/SIGINT. Waits in the main loop and the heartbeat watch it.
STOP = threading.Event()


class _Status(object):
    """Shipper state for the heartbeat, shared with the delivery loop."""

    def __init__(self):
        self.lock = threading.Lock()
        self.state = "ok"            # "ok" or "stalled"
        self.stalled_since = ""      # UTC time the current stall began
        self.poison_cursor = ""      # entry replaced as poison, not yet reported


STATUS = _Status()


def _run(args, timeout=5):
    """Run a helper command, returning stripped stdout ('' on any failure)."""
    try:
        return subprocess.check_output(
            args, universal_newlines=True, timeout=timeout,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return ""


def _primary_ip():
    """Best-effort primary IPv4 address.

    Prefer the source address of the default route (what peers actually see).
    ``hostname -I`` is a Debian/net-tools extension that is missing on
    Arch/CachyOS, so every source is optional and all failures stay silent.
    """
    out = _run(["ip", "-4", "route", "get", "1.1.1.1"])
    if out:
        parts = out.split()
        for index, token in enumerate(parts[:-1]):
            if token == "src":
                candidate = parts[index + 1]
                if candidate and not candidate.startswith("127."):
                    return candidate
    out = _run(["hostname", "-I"])
    for candidate in out.split():
        if candidate and not candidate.startswith("127.") and ":" not in candidate:
            return candidate
    out = _run(["hostname", "-i"])
    for candidate in out.split():
        if candidate and not candidate.startswith("127.") and ":" not in candidate:
            return candidate
    try:
        candidate = socket.gethostbyname(socket.gethostname())
        if candidate and not candidate.startswith("127."):
            return candidate
    except Exception:
        pass
    return ""


def _os_version():
    pretty = ""
    try:
        with open("/etc/os-release", encoding="utf-8", errors="replace") as handle:
            for line in handle.read().splitlines():
                if line.startswith("PRETTY_NAME="):
                    pretty = line.split("=", 1)[1].strip().strip('"')
                    break
    except Exception:
        pretty = ""
    kernel = os.uname().release
    return ("%s (kernel %s)" % (pretty, kernel)).strip() if pretty else kernel


def _snoopy_version():
    out = _run(["snoopy", "--version"])
    if out:
        return out.splitlines()[0].strip()
    out = _run(["dpkg-query", "-W", "-f=${Version}", "snoopy"])
    if out:
        return out.splitlines()[0].strip()
    return ""


def _host_metadata():
    snoopy = _snoopy_version()
    agent = "shipper 3" + (", snoopy %s" % snoopy if snoopy else "")
    return {
        "ip_address": _primary_ip(),
        "os_version": _os_version(),
        "agent_version": agent,
    }


HOST_META = _host_metadata()


def normalize(entry):
    """Map one journald JSON entry to the Event Horizon flat schema."""
    timestamp = ""
    try:
        ts_int = int(entry.get("__REALTIME_TIMESTAMP", 0)) / 1000000
        timestamp = datetime.fromtimestamp(
            ts_int, tz=timezone.utc
        ).isoformat().replace("+00:00", "Z")
    except Exception:
        pass
    try:
        prio = int(entry.get("PRIORITY", 6) or 6)
    except Exception:
        prio = 6
    return {
        "source_computer": HOSTNAME,
        "source_type": "linux_journald",
        "os": "linux",
        "channel": entry.get("_SYSTEMD_UNIT") or entry.get("SYSLOG_IDENTIFIER", "system"),
        "provider_name": entry.get("SYSLOG_IDENTIFIER", ""),
        "event_id": prio,
        "timestamp": timestamp,
        "level": "warning" if prio <= 3 else "info",
        "message": entry.get("MESSAGE", ""),
        "computer_name": HOSTNAME,
        "ip_address": HOST_META.get("ip_address", ""),
        "os_version": HOST_META.get("os_version", ""),
        "agent_version": HOST_META.get("agent_version", ""),
        "process_id": int(entry.get("_PID", 0) or 0),
        "thread_id": int(entry.get("_TID", 0) or 0),
        "keywords": "",
        "correlation_id": "",
        "fields": {
            "unit": entry.get("_SYSTEMD_UNIT", ""),
            "syslog_identifier": entry.get("SYSLOG_IDENTIFIER", ""),
            "comm": entry.get("_COMM", ""),
            "exe": entry.get("_EXE", ""),
            "uid": entry.get("_UID", ""),
            "gid": entry.get("_GID", ""),
            "boot_id": entry.get("_BOOT_ID", ""),
            "priority": str(entry.get("PRIORITY", "6")),
            "ip_address": HOST_META.get("ip_address", ""),
            "os_version": HOST_META.get("os_version", ""),
            "agent_version": HOST_META.get("agent_version", ""),
            "source_type": "linux_journald",
        },
        "raw_json": json.dumps(entry),
    }


def classify(status):
    """What a status that is not 2xx means: auth, refused or transient.

    Only a refusal can lead to a placeholder. Anything not known to refuse
    the content (timeouts, connection errors and resets, 408, 429, 502, 503,
    504, other 5xx) is transient: retried, never a reason to replace.
    """
    if status in AUTH_STATUSES:
        return "auth"
    if (400 <= status < 500 and status not in (408, 429)) or status in (500, 501):
        return "refused"
    return "transient"


def counts_toward_poison(status, retry_after):
    """Whether a transient failure of one entry may count as evidence that its
    content is the cause: no answer at all (a timeout or reset), or a 502 or 504
    without Retry-After. Throttling and busy answers (408, 429, 503, anything
    carrying Retry-After) only ever mean "wait".
    """
    return retry_after is None and (status == 0 or status in (502, 504))


def _retry_after(value):
    """Seconds from a Retry-After header (seconds or an HTTP date), or None."""
    if not value:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = email.utils.parsedate_to_datetime(value)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError):
        return None


def _post(events):
    """POST one batch. Returns (status, reply, retry_after, detail).

    status is 0 when there was no answer (timeout, refused connection).
    """
    body = json.dumps({"events": events}).encode()
    req = urllib.request.Request(COLLECTOR_URL, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    if COLLECTOR_TOKEN:
        req.add_header("Authorization", "Bearer " + COLLECTOR_TOKEN)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            status = resp.getcode()
    except urllib.error.HTTPError as exc:
        retry_after = _retry_after((exc.headers or {}).get("Retry-After"))
        return exc.code, {}, retry_after, "HTTP %d" % exc.code
    except Exception as exc:
        return 0, {}, None, "no answer: %s" % exc
    try:
        reply = json.loads(raw.decode("utf-8", "replace") or "{}")
    except ValueError:
        reply = {}
    return status, (reply if isinstance(reply, dict) else {}), None, "HTTP %d" % status


def _log_rejected(reply, items):
    """The collector kept the batch but refused some events in it: log, do not retry."""
    rejected = reply.get("rejected")
    if not isinstance(rejected, list):
        return
    for item in rejected:
        if not isinstance(item, dict):
            continue
        index = item.get("index")
        cursor = "?"
        if isinstance(index, int) and 0 <= index < len(items):
            cursor = items[index][1]
        sys.stderr.write("collector rejected the event at cursor %s (%s); not retried\n"
                         % (cursor, str(item.get("reason", ""))[:200]))


def _shorten(event):
    """Cut what makes one event too large for a request, and mark it."""
    message = str(event.get("message", ""))
    event["truncated"] = True
    event["original_message_length"] = len(message)
    if len(message) > MAX_MESSAGE:
        event["message"] = message[:MAX_MESSAGE] + " [truncated by the shipper]"
    event["raw_json"] = ""
    return event


def placeholder(event, cursor, status, kind):
    """A content-free stand-in for an entry: kind "refused", "poison" or "probe".

    It says where the entry is and why, and carries none of its content: only
    journald's own fields (unit, receive time), the cursor and the entry's
    size, so a crafted entry cannot make its placeholder fail as well.
    """
    fields = event.get("fields") if isinstance(event.get("fields"), dict) else {}
    unit = str(fields.get("unit", "") or "")
    why = "HTTP %d" % status if status else "no answer"
    if kind == "probe":
        message = ("Delivery check from the shipper: the journal entry at cursor %s failed %d "
                   "times in a row (%s). This event carries none of its content; the entry is "
                   "still being sent." % (cursor, ENTRY_TRANSIENTS, why))
    elif kind == "poison":
        message = ("Journal entry not delivered: every attempt to send it failed (%s) while the "
                   "collector accepted a content-free check, so its content is the likely cause. "
                   "It was not sent; it is still in this host's journal at cursor %s." % (why, cursor))
    else:
        message = ("Journal entry not delivered: the collector refused it (%s). Its content "
                   "was not sent; it is still in this host's journal at cursor %s." % (why, cursor))
    marker = {
        "placeholder": "true",
        "unit": unit,
        "cursor": cursor,
        "size": str(len(json.dumps(event).encode())),
        "http_status": str(status),
        "source_type": "linux_journald",
    }
    if kind in ("probe", "poison"):
        marker[kind] = "true"
    return {
        "source_computer": HOSTNAME,
        "source_type": "linux_journald",
        "os": "linux",
        "channel": unit or "journal",
        "provider_name": "eventhorizon-shipper",
        "event_id": 0,
        "timestamp": event.get("timestamp", ""),
        "level": "info" if kind == "probe" else "warning",
        "message": message,
        "computer_name": HOSTNAME,
        "fields": marker,
        "raw_json": "",
    }


def _too_big(event):
    """Whether an event is over MAX_SEND before any shortening."""
    return not event.get("truncated") and len(json.dumps(event)) > MAX_SEND


def deliver(items):
    """Post (event, cursor) pairs in order, splitting on 413.

    An event over MAX_SEND is shortened and marked before it is first sent, so
    size alone cannot hold the stream.

    Returns (done, status, retry_after, detail): done is how many entries from
    the front the collector accepted; the rest describe the request that
    failed. A single event that is too large is sent once more, shortened
    and marked as truncated.
    """
    items = [(_shorten(event) if _too_big(event) else event, cursor) for event, cursor in items]
    status, reply, retry_after, detail = _post([event for event, _cursor in items])
    if 200 <= status < 300:
        _log_rejected(reply, items)
        return len(items), status, None, detail
    if status != 413:
        return 0, status, retry_after, detail
    if len(items) > 1:
        half = len(items) // 2
        first = deliver(items[:half])
        if first[0] < half:
            return first
        rest = deliver(items[half:])
        return (half + rest[0],) + rest[1:]
    event, cursor = items[0]
    if not event.get("truncated"):
        return deliver([(_shorten(event), cursor)])
    return 0, status, None, detail


def _utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Sender(object):
    """Delivers read events in order and decides what each answer means.

    * 2xx: done. Events the collector reports as rejected are logged.
    * 401 or 403: the token is wrong. Hold everything and retry every
      AUTH_BACKOFF seconds; never split, probe or replace.
    * 413: split at once (deliver).
    * Any other failure: retry with backoff (jitter, up to MAX_BACKOFF,
      honouring Retry-After); nothing is dropped. After CHUNK_FAILURES
      failures in a row the batch is split in halves, which only narrows
      down the entry that fails.
    * One entry refused (400, 422 and other 4xx except 408 and 429, 500,
      501) ENTRY_REFUSALS times in a row on its own: a placeholder takes
      its place. A refusal that carries Retry-After is still a refusal.
    * Throttling and busy answers (408, 429, 503, a 502 or 504 with
      Retry-After, and any other 5xx not named here) only ever mean
      "wait": they reset the evidence below.
    * One entry failing on its own with no answer (timeout, reset) or a 502
      or 504 without Retry-After, ENTRY_TRANSIENTS times in a row: send a
      content-free probe. Probe refused or failed: the trouble is
      collector-wide, so hold. Probe accepted and the entry fails the same
      way right after: one round of evidence that its content is the cause.
      After POISON_ROUNDS such rounds, spaced ROUND_DELAY_MIN doubling up to
      ROUND_DELAY_MAX apart, a placeholder marked as poison takes its place.
      A success, a refusal or a throttling answer starts the count over.
    """

    def __init__(self, save_cursor, clock=time.monotonic):
        self.pending = []           # (event, cursor) read but not yet done
        self.save_cursor = save_cursor
        self.clock = clock
        self.holding = False
        self.retry_at = 0.0
        self.last_flush = clock()
        self.backoff = 0.0
        self.span = None            # entries per attempt while narrowing down
        self.failures = 0           # the batch at the front: failures in a row
        self.solo_refusals = 0      # the front entry alone: refusals in a row
        self.solo_transients = 0    # the front entry alone: counted failures in a row
        self.poison_rounds = 0      # rounds of probe accepted, then the entry failed again
        self.round_delay = 0.0      # wait before the next round, set by _probe
        self.logged_at = 0.0

    def _advance(self, done):
        if not done:
            return
        self.save_cursor(self.pending[done - 1][1])
        self.pending = self.pending[done:]
        self.failures = self.solo_refusals = self.solo_transients = 0
        self.poison_rounds = 0

    def flush(self):
        now = self.clock()
        self.last_flush = now
        if not self.pending:
            return
        size = len(self.pending) if self.span is None else min(self.span, len(self.pending))
        done, status, retry_after, detail = deliver(self.pending[:size])
        self._advance(done)
        if done == size:
            self._moved_on(now)
            return
        kind = classify(status)
        result = None
        if kind == "auth":
            pass
        elif size - done > 1:
            self.failures += 1
            if self.failures >= CHUNK_FAILURES:
                # Narrow down: retry the halves separately. Nothing is dropped.
                self.span = max(1, (size - done) // 2)
                self.failures = 0
                self.backoff = 0.0
        elif kind == "refused":
            self.solo_transients = 0
            self.solo_refusals += 1
            if self.solo_refusals >= ENTRY_REFUSALS:
                result = self._replace("refused", status, detail)
        elif counts_toward_poison(status, retry_after):
            self.solo_refusals = 0
            self.solo_transients += 1
            if self.solo_transients >= ENTRY_TRANSIENTS:
                result = self._probe(status, detail)
        else:
            # Throttling or a busy collector: only ever a reason to wait.
            self.solo_refusals = self.solo_transients = self.poison_rounds = 0
        if result == "moved":
            self.span = None
            self._moved_on(now)
            return
        if result is not None:
            _done, status, retry_after, detail = result
            kind = classify(status)
        if kind == "auth":
            self._stalled(now, "the collector rejected the ingest token (%s)" % detail)
            self.retry_at = now + AUTH_BACKOFF
            return
        self._stalled(now, "the collector did not accept %d events (%s)" % (len(self.pending), detail))
        if self.round_delay:
            delay, self.round_delay = self.round_delay, 0.0
        elif kind == "transient" and retry_after is not None:
            delay = min(MAX_BACKOFF, retry_after)
        else:
            self.backoff = min(MAX_BACKOFF, max(1.0, self.backoff * 2))
            delay = self.backoff * random.uniform(0.5, 1.0)
        self.retry_at = self.clock() + delay

    def _moved_on(self, now):
        """The front moved: finish, or go on with the rest at once."""
        if self.pending:
            self.retry_at = now
        else:
            self.span = None
            self._ok()

    def _replace(self, kind, status, detail):
        """Send a placeholder for the front entry. Returns "moved" or the failed result."""
        event, cursor = self.pending[0]
        result = deliver([(placeholder(event, cursor, status, kind), cursor)])
        if not result[0]:
            sys.stderr.write("the collector did not accept a placeholder either (%s); holding\n" % result[3])
            return result
        self._advance(1)
        if kind == "poison":
            sys.stderr.write("ALERT: the journal entry at cursor %s failed every time it was sent (%s) "
                             "while the collector accepted a content-free probe; replaced it with a "
                             "placeholder\n" % (cursor, detail))
            with STATUS.lock:
                STATUS.poison_cursor = cursor
        else:
            sys.stderr.write("replaced the journal entry at cursor %s with a placeholder: the collector "
                             "refused it %d times (%s)\n" % (cursor, ENTRY_REFUSALS, detail))
        return "moved"

    def _probe(self, status, detail):
        """Tell a collector-wide failure from one tied to the front entry's content.

        Returns "moved" when the front moved on, else the result to back off from.
        """
        event, cursor = self.pending[0]
        probe = deliver([(placeholder(event, cursor, status, "probe"), cursor)])
        if not probe[0]:
            sys.stderr.write("the content-free probe failed as well (%s): the collector is failing "
                             "as a whole; holding\n" % probe[3])
            self.poison_rounds = 0
            return probe
        result = deliver(self.pending[:1])
        if result[0]:
            self._advance(1)
            return "moved"
        if classify(result[1]) == "refused":
            self.solo_transients = self.poison_rounds = 0
            self.solo_refusals = 1
            return result
        if not counts_toward_poison(result[1], result[2]):
            self.solo_transients = self.poison_rounds = 0
            return result
        self.poison_rounds += 1
        if self.poison_rounds >= POISON_ROUNDS:
            return self._replace("poison", result[1], result[3])
        self.round_delay = min(ROUND_DELAY_MAX, ROUND_DELAY_MIN * 2 ** (self.poison_rounds - 1))
        sys.stderr.write("the journal entry at cursor %s failed again right after an accepted probe "
                         "(%s); round %d of %d, checking again in %ds\n"
                         % (cursor, result[3], self.poison_rounds, POISON_ROUNDS, self.round_delay))
        return result

    def _stalled(self, now, reason):
        self.holding = True
        if STATUS.state != "stalled":
            with STATUS.lock:
                STATUS.state = "stalled"
                STATUS.stalled_since = _utc_now()
            sys.stderr.write("shipper stalled: %s; holding %d events and retrying with backoff\n"
                             % (reason, len(self.pending)))
            self.logged_at = now
        elif now - self.logged_at >= LOG_EVERY:
            sys.stderr.write("shipper still stalled since %s: %s; holding %d events\n"
                             % (STATUS.stalled_since, reason, len(self.pending)))
            self.logged_at = now

    def _ok(self):
        self.holding = False
        self.backoff = 0.0
        self.retry_at = 0.0
        if STATUS.state != "ok":
            sys.stderr.write("shipper ok: the collector accepts events again (stalled since %s)\n"
                             % STATUS.stalled_since)
            with STATUS.lock:
                STATUS.state = "ok"
                STATUS.stalled_since = ""


def _tail_cursor():
    """Cursor of the newest journal entry ('' for an empty journal)."""
    for line in _run(["journalctl", "-n", "1", "-o", "json"], timeout=10).splitlines():
        try:
            return str(json.loads(line).get("__CURSOR", ""))
        except ValueError:
            continue
    return ""


def _save_cursor(value):
    """Atomically persist the last acknowledged journal cursor."""
    if not value:
        return
    tmp = CURSOR_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(value)
        os.replace(tmp, CURSOR_FILE)
    except OSError as exc:
        sys.stderr.write("cursor save failed: %s\n" % exc)


def _heartbeat_payload():
    with STATUS.lock:
        state, since, poison = STATUS.state, STATUS.stalled_since, STATUS.poison_cursor
    payload = {
        "heartbeat": True,
        "source_computer": HOSTNAME,
        "source_type": "linux_journald",
        "os": "linux",
        "agent_version": HOST_META.get("agent_version", ""),
        "shipper_state": state,
        "stalled_since": since,
    }
    if poison:
        # Reported until one heartbeat carrying it is accepted. A stall that
        # is still going on keeps "stalled" as the state.
        payload["poison_cursor"] = poison
        if state == "ok":
            payload["shipper_state"] = "isolated_poison"
    return payload


def _heartbeat_body():
    return json.dumps(_heartbeat_payload()).encode()


def _send_heartbeat():
    """POST one heartbeat; True when the collector accepted it."""
    payload = _heartbeat_payload()
    try:
        req = urllib.request.Request(COLLECTOR_URL, data=json.dumps(payload).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        if COLLECTOR_TOKEN:
            req.add_header("Authorization", "Bearer " + COLLECTOR_TOKEN)
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
    except Exception as exc:
        sys.stderr.write("heartbeat failed: %s\n" % exc)
        return False
    with STATUS.lock:
        if payload.get("poison_cursor") and STATUS.poison_cursor == payload["poison_cursor"]:
            STATUS.poison_cursor = ""
    return True


def _heartbeat_loop():
    while not STOP.is_set():
        _send_heartbeat()
        STOP.wait(HEARTBEAT_SECONDS)


def main():
    if not COLLECTOR_URL:
        sys.stderr.write("EH_COLLECTOR_URL is not set\n")
        return 2

    try:
        os.makedirs(os.path.dirname(CURSOR_FILE), exist_ok=True)
    except OSError as exc:
        sys.stderr.write("cannot create cursor directory: %s\n" % exc)
        return 2

    cursor = ""
    try:
        with open(CURSOR_FILE, encoding="utf-8") as handle:
            cursor = handle.read().strip()
    except OSError:
        cursor = ""

    flush_now = threading.Event()

    def _on_stop(_signum, _frame):
        STOP.set()

    def _on_hup(_signum, _frame):
        flush_now.set()

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _on_hup)

    threading.Thread(target=_heartbeat_loop, daemon=True).start()

    # On a fresh start, follow from the newest entry instead of replaying the
    # whole journal, and store that position at once: if the first posts fail
    # and the shipper restarts, it resumes there instead of skipping ahead to
    # "now". With a stored cursor, resume right after the last delivered event.
    if not cursor:
        cursor = _tail_cursor()
        _save_cursor(cursor)
    cmd = ["journalctl", "-o", "json", "-f", "-n", "0"]
    if cursor:
        cmd = ["journalctl", "-o", "json", "-f", "--after-cursor=" + cursor]
    try:
        proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            universal_newlines=True, bufsize=1,
        )
    except OSError as exc:
        sys.stderr.write("cannot start journalctl: %s\n" % exc)
        return 2

    # Bounded: when it is full the reader blocks, the pipe fills, and
    # journalctl waits. Memory stays at QUEUE_LINES plus one batch.
    lines = queue.Queue(maxsize=QUEUE_LINES)

    def _reader():
        try:
            for line in proc.stdout:
                lines.put(line)
        finally:
            lines.put(None)

    threading.Thread(target=_reader, daemon=True).start()

    sender = Sender(_save_cursor)

    def accept(line):
        line = line.strip()
        if not line:
            return
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return
        unit = str(entry.get("_SYSTEMD_UNIT", "") or "")
        cgroup = str(entry.get("_SYSTEMD_CGROUP", "") or "")
        # Never ship the shipper's own log chatter back to the collector.
        if unit == SELF_UNIT or unit.endswith("/" + SELF_UNIT) or SELF_UNIT in cgroup:
            return
        sender.pending.append((normalize(entry), str(entry.get("__CURSOR", ""))))

    rc = 0
    ended = False
    while not STOP.is_set():
        if flush_now.is_set():
            flush_now.clear()
            sender.flush()
        now = time.monotonic()
        if sender.holding:
            # Retry the same batch; take no new lines meanwhile.
            if now >= sender.retry_at:
                sender.flush()
            else:
                STOP.wait(min(0.5, sender.retry_at - now))
            continue
        if len(sender.pending) >= BATCH or (sender.pending and now - sender.last_flush >= INTERVAL):
            sender.flush()
            continue
        if ended:
            break
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            continue
        if line is None:
            if not STOP.is_set():
                sys.stderr.write("journalctl exited unexpectedly\n")
                rc = 1
            ended = True
            continue
        accept(line)

    # Stopping: one last attempt for what was read; the cursor covers only
    # what is done, so the rest is read again on the next start.
    sender.flush()

    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    return rc


if __name__ == "__main__":
    sys.exit(main())
'''


# ---------------------------------------------------------------------------
# Embedded verification helpers (run from the generated bash script)
# ---------------------------------------------------------------------------
VERIFY_POST_PY = r'''import json
import os
import sys
import urllib.request
import uuid
from datetime import datetime, timezone

# The token comes from the environment, never from argv: argv is visible to
# every local user (ps, /proc) and snoopy logs it.
url, host = sys.argv[1], sys.argv[2]
token = os.environ.get("EH_COLLECTOR_TOKEN", "")
probe_id = str(uuid.uuid4())
now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

event = {
    "events": [{
        "source_computer": host,
        "source_type": "linux_journald",
        "os": "linux",
        "channel": "event-horizon-onboarding",
        "event_id": 9001,
        "provider_name": "eventhorizon-setup",
        "timestamp": now,
        "level": "info",
        "message": "Event Horizon onboarding test event " + probe_id,
        "fields": {"priority": "6"},
    }]
}


def call(payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode() or "{}")


try:
    payload = call(event)
except Exception as exc:
    sys.stderr.write("ERROR: collector did not accept the onboarding event: %s\n" % exc)
    sys.exit(1)

if int(payload.get("inserted", 0)) < 1:
    sys.stderr.write("ERROR: onboarding event was not stored: %r\n" % payload)
    sys.exit(1)

try:
    receipt = call({"probe_lookup": probe_id, "source_computer": host})
except Exception as exc:
    sys.stderr.write("ERROR: probe read-back failed: %s\n" % exc)
    sys.exit(1)

if not receipt.get("found"):
    sys.stderr.write(
        "ERROR: onboarding event was accepted but cannot be read back: %r\n" % receipt
    )
    sys.exit(1)
if str(receipt.get("level", "")).lower() != "info":
    sys.stderr.write("ERROR: stored level is %r, expected info\n" % receipt.get("level"))
    sys.exit(1)
if not receipt.get("timestamp"):
    sys.stderr.write("ERROR: stored timestamp is empty\n")
    sys.exit(1)
print("  - onboarding event stored: level=%s timestamp=%s" % (
    receipt.get("level"), receipt.get("timestamp")))
'''


TOKEN_CHECK_PY = r'''import json
import os
import sys
import urllib.error
import urllib.request
import uuid

# A probe lookup for a random id needs the ingest token and only reads, so it
# proves the token works before anything on this host changes. Exit 3: the
# collector rejected the token.
url, host = sys.argv[1], sys.argv[2]
token = os.environ.get("EH_COLLECTOR_TOKEN", "")
payload = {"probe_lookup": str(uuid.uuid4()), "source_computer": host}
req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST")
req.add_header("Content-Type", "application/json")
if token:
    req.add_header("Authorization", "Bearer " + token)
try:
    with urllib.request.urlopen(req, timeout=15) as resp:
        resp.read()
except urllib.error.HTTPError as exc:
    if exc.code in (401, 403):
        sys.stderr.write("the collector rejected the ingest token (HTTP %d)\n" % exc.code)
        sys.exit(3)
    sys.stderr.write("the ingest check failed: HTTP %d\n" % exc.code)
    sys.exit(1)
except Exception as exc:
    sys.stderr.write("the ingest check failed: %s\n" % exc)
    sys.exit(1)
'''


VERIFY_POLL_PY = r'''import json
import os
import sys
import time
import urllib.request

# The token comes from the environment, never from argv (see VERIFY_POST_PY).
url, host, probe_id = sys.argv[1], sys.argv[2], sys.argv[3]
token = os.environ.get("EH_COLLECTOR_TOKEN", "")


def lookup():
    payload = {"probe_lookup": probe_id, "source_computer": host}
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode() or "{}")


start = time.monotonic()
deadline = start + 30.0
receipt = {}
last_error = ""
while time.monotonic() < deadline:
    try:
        receipt = lookup()
        last_error = ""
    except Exception as exc:
        receipt = {}
        last_error = str(exc)
    if receipt.get("found"):
        break
    time.sleep(0.5)

if not receipt.get("found"):
    sys.stderr.write(
        "ERROR: real-path probe %s was not found within 30s%s\n"
        % (probe_id, (": " + last_error) if last_error else "")
    )
    sys.stderr.write(
        "Check: sudo systemctl status eventhorizon-ship-journal.service; "
        "sudo journalctl -u eventhorizon-ship-journal -n 30\n"
    )
    sys.exit(1)

if str(receipt.get("level", "")).lower() != "info":
    sys.stderr.write("ERROR: probe stored level is %r, expected info\n" % receipt.get("level"))
    sys.exit(1)
if not receipt.get("timestamp"):
    sys.stderr.write("ERROR: probe stored timestamp is empty\n")
    sys.exit(1)

elapsed = time.monotonic() - start
print("  - real-path probe stored after %.1fs: level=%s timestamp=%s" % (
    elapsed, receipt.get("level"), receipt.get("timestamp")))
'''


# ---------------------------------------------------------------------------
# Generated bash script
# ---------------------------------------------------------------------------
_SCRIPT_TEMPLATE = r'''#!/usr/bin/env bash
#
# Event Horizon — Linux Helper
#
# Configures this machine to forward Linux telemetry to an Event Horizon
# collector.  Supports two modes:
#
#   full           journald persistence + snoopy command logging + shipper
#                  (Debian/Ubuntu and derivatives)
#   journald-only  journald persistence + shipper, no snoopy
#                  (Arch/CachyOS/Fedora/RHEL and any other systemd distro;
#                   automatic on non-Debian hosts, or use --journald-only)
#
# Everything that changes the system happens after a preflight that checks
# privileges, tools, the package manager, and collector reachability.  A
# failed install restores /etc/systemd/journald.conf and removes partial
# artifacts.  Run with --uninstall to remove everything this script added.
#
# Tested on Ubuntu 24.04 and CachyOS (Arch-based).
#
set -euo pipefail

JOURNALD_ONLY=0
UNINSTALL=0
FORCE=0

usage() {
  cat <<'USAGE'
Event Horizon — Linux helper

Usage:
  sudo bash event-horizon-configure-linux.sh [options]

Options:
  --journald-only   Journald + shipper only; skip snoopy command logging.
                    This is automatic on Arch/CachyOS/Fedora and any other
                    non-Debian host.  Command-line/exec logging is then
                    unavailable; journald auth/service/kernel events still ship.
  --uninstall       Remove the shipper, snoopy preload hook (Debian), and
                    restore the original /etc/systemd/journald.conf.
  --force           Allow installing on the collector host itself.
  -h, --help        Show this help.

Supported:
  Debian/Ubuntu (and derivatives): full mode with snoopy.
  Arch/CachyOS/Fedora/RHEL/other systemd: journald-only mode.
USAGE
}

for arg in "$@"; do
  case "$arg" in
    --journald-only) JOURNALD_ONLY=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --force) FORCE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

# ---------------------------------------------------------------------------
# Small guarded command wrappers.
#
# Every external tool is checked with `command -v` before use.  A missing
# *optional* tool therefore cannot abort the script under `set -e` with a
# cryptic "command not found"; required tools are reported by preflight.
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
    return $?
  fi
  if ! have sudo; then
    echo "ERROR: sudo is required but was not found" >&2
    return 127
  fi
  sudo -n "$@"
}

sys() { have systemctl || { echo "ERROR: systemctl not found" >&2; return 127; }; as_root systemctl "$@"; }
py3() { have python3 || { echo "ERROR: python3 not found" >&2; return 127; }; python3 "$@"; }
grep_t() { have grep || return 127; grep "$@"; }
grep_root() { have grep || return 127; as_root grep "$@"; }
sed_root() { have sed || return 127; as_root sed "$@"; }
tee_root() { have tee || return 127; as_root tee "$@"; }
install_root() { have install || return 127; as_root install "$@"; }
mkdir_root() { have mkdir || return 127; as_root mkdir "$@"; }
chmod_root() { have chmod || return 127; as_root chmod "$@"; }
rm_root() { have rm || return 127; as_root rm "$@"; }
rm_t() { have rm || return 127; rm "$@"; }
cp_root() { have cp || return 127; as_root cp "$@"; }
cmp_t() { have cmp || return 127; cmp "$@"; }
mktemp_t() { have mktemp || return 127; mktemp "$@"; }
date_u() { have date || return 127; date -u "$@"; }
apt_get() { have apt-get || { echo "ERROR: apt-get not found" >&2; return 127; }; as_root apt-get "$@"; }
dpkg_query() { have dpkg-query || return 127; dpkg-query "$@"; }
dpkg_list() { have dpkg || return 127; dpkg "$@"; }
debconf_set() { have debconf-set-selections || return 127; as_root debconf-set-selections "$@"; }
dpkg_reconfigure() { have dpkg-reconfigure || return 127; as_root dpkg-reconfigure "$@"; }

die() { echo "ERROR: $*" >&2; exit 1; }

LOCAL_HOSTNAME=""
if have uname; then
  LOCAL_HOSTNAME="$(uname -n 2>/dev/null || true)"
fi
if [ -z "$LOCAL_HOSTNAME" ] && have hostname; then
  LOCAL_HOSTNAME="$(hostname 2>/dev/null || true)"
fi
LOCAL_HOSTNAME_FQDN=""
if have hostname; then
  LOCAL_HOSTNAME_FQDN="$(hostname -f 2>/dev/null || true)"
fi

# ---------------------------------------------------------------------------
# Collector target (baked in by the Event Horizon collector)
# ---------------------------------------------------------------------------
COLLECTOR_BASE=__COLLECTOR_BASE__
COLLECTOR_URL="$COLLECTOR_BASE/api/v1/events/ingest"
COLLECTOR_HEALTH="$COLLECTOR_BASE/api/v1/health"
COLLECTOR_HOST=__COLLECTOR_HOST__
COLLECTOR_HOSTNAME=__COLLECTOR_HOSTNAME__
COLLECTOR_TOKEN=__COLLECTOR_TOKEN__
# 1 when the collector requires an ingest token (WELC_INGEST_TOKEN is set).
TOKEN_REQUIRED=__TOKEN_REQUIRED__

SHIPPER_DIR="/opt/event-horizon-linux"
ENV_PATH="/etc/eventhorizon-linux.env"
UNIT_PATH="/etc/systemd/system/eventhorizon-ship-journal.service"
STATE_DIR="/var/lib/event-horizon-linux"
STATE_FILE="$STATE_DIR/install-state"
JOURNALD_CONF="/etc/systemd/journald.conf"
PRELOAD_FILE="/etc/ld.so.preload"

# ---------------------------------------------------------------------------
# Distro detection (read-only, before any mutation)
# ---------------------------------------------------------------------------
DISTRO_ID="unknown"
DISTRO_LIKE=""
DISTRO_NAME="unknown"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO_ID="${ID:-unknown}"
  DISTRO_LIKE="${ID_LIKE:-}"
  DISTRO_NAME="${PRETTY_NAME:-${NAME:-$DISTRO_ID}}"
fi

DEBIAN_FAMILY=0
case " $DISTRO_ID $DISTRO_LIKE " in
  *" debian "*|*" ubuntu "*) DEBIAN_FAMILY=1 ;;
esac

MODE="full"
if [ "$DEBIAN_FAMILY" -ne 1 ]; then
  MODE="journald-only"
fi
if [ "$JOURNALD_ONLY" -eq 1 ]; then
  MODE="journald-only"
fi

echo "=== Event Horizon - Linux Collector Setup ==="
echo "Distro: $DISTRO_NAME ($DISTRO_ID)"
echo "Mode:   $MODE"
if [ "$MODE" = "journald-only" ]; then
  echo "snoopy command-line/exec logging is NOT installed in this mode."
  echo "journald authentication, service, kernel, and audit events still ship."
fi
echo ""

# ---------------------------------------------------------------------------
# Privileges / preflight
# ---------------------------------------------------------------------------
ensure_root() {
  if [ "$(id -u)" -eq 0 ]; then
    return 0
  fi
  if ! have sudo; then
    die "root privileges are required and sudo is not installed"
  fi
  if sudo -n true 2>/dev/null; then
    return 0
  fi
  if [ -t 0 ]; then
    echo "sudo needs a password; prompting once..."
    sudo -v || die "sudo authentication failed"
    return 0
  fi
  die "root privileges are required. Re-run as root, or allow passwordless sudo for this user."
}

MISSING=""
need() { have "$1" || MISSING="$MISSING $1"; }

health_check() {
  py3 - "$COLLECTOR_HEALTH" <<'PYEOF'
import sys
import urllib.request

url = sys.argv[1]
try:
    with urllib.request.urlopen(url, timeout=10) as resp:
        code = int(getattr(resp, "status", 0) or resp.getcode())
except Exception as exc:
    print("cannot reach %s: %s" % (url, exc), file=sys.stderr)
    sys.exit(1)
if not (200 <= code < 300):
    print("%s returned HTTP %s" % (url, code), file=sys.stderr)
    sys.exit(1)
PYEOF
}

# >>> self-ingest-guard
# ---------------------------------------------------------------------------
# Self-ingest guard
#
# A name comparison alone is unreliable.  The collector may be addressed by
# IP, localhost, or a DNS alias, and the collector host often knows itself by
# a different name than the one baked into the script (for example the
# deployment sets the service hostname to "eventhorizon" while the machine
# itself is called "srv01.example").  Decide from network identity instead:
# resolve the collector and compare the result with this machine's names and
# interface addresses.
# ---------------------------------------------------------------------------
collector_addresses() {
  # Print every address the collector host resolves to, one per line.
  target="$1"
  addrs=""
  if have getent; then
    addrs="$(getent ahosts "$target" 2>/dev/null | awk '{print $1}' | awk '!seen[$0]++' || true)"
  fi
  if [ -z "$addrs" ] && have python3; then
    addrs="$(py3 -c '
import socket
import sys
seen = set()
try:
    infos = socket.getaddrinfo(sys.argv[1], None)
except Exception:
    sys.exit(0)
for info in infos:
    addr = info[4][0]
    if addr not in seen:
        seen.add(addr)
        print(addr)
' "$target" 2>/dev/null || true)"
  fi
  printf '%s\n' "$addrs" | awk 'NF'
}

local_addresses() {
  # Print this machine's global interface addresses, one per line (no CIDR).
  if ! have ip; then
    return 0
  fi
  ip -4 -o addr show scope global 2>/dev/null \
    | awk '{ sub(/\/.*/, "", $4); if ($4 ~ /^[0-9]+\./) print $4 }' || true
  ip -6 -o addr show scope global 2>/dev/null \
    | awk '{ sub(/\/.*/, "", $4); if ($4 ~ /:/) print $4 }' || true
}

detect_self_ingest() {
  # Sets SELF_INGEST_REASON to a human-readable reason when the collector is
  # this machine, or to the empty string otherwise.
  target="$COLLECTOR_HOST"
  reason=""
  target_lc="${target,,}"

  # 1. Literal loopback / local names.
  case "$target_lc" in
    127.0.0.1|::1|localhost|localhost.localdomain)
      reason="the collector is addressed as $target"
      ;;
  esac

  # 2. Name identity (case-insensitive): the collector name is this machine's
  #    name or FQDN.
  if [ -z "$reason" ]; then
    for local_name in "$LOCAL_HOSTNAME" "$LOCAL_HOSTNAME_FQDN"; do
      [ -n "$local_name" ] || continue
      if [ "${local_name,,}" = "$target_lc" ]; then
        reason="the collector host name matches this machine's name ($local_name)"
        break
      fi
    done
  fi

  # 3. Address identity: the collector resolves to this machine.
  if [ -z "$reason" ]; then
    resolved="$(collector_addresses "$target")"
    if [ -n "$resolved" ]; then
      local_ips="$(local_addresses)"
      while IFS= read -r addr; do
        [ -n "$addr" ] || continue
        case "$addr" in
          127.0.0.1|::1|0.0.0.0|::)
            reason="the collector resolves to the loopback address $addr"
            break
            ;;
        esac
        if [ -n "$local_ips" ] && printf '%s\n' "$local_ips" | grep_t -Fqx -- "$addr"; then
          reason="the collector resolves to a local interface address ($addr)"
          break
        fi
      done <<< "$resolved"
    fi
  fi

  # 4. Kernel route identity: `ip route get` answers "local <addr> dev lo"
  #    for an address assigned to this machine.  Do NOT compare the route
  #    source address with the local interface list: for a *remote* host the
  #    source is this machine's own address, so that comparison would match
  #    every reachable host.
  if [ -z "$reason" ] && have ip; then
    route_line="$(ip -4 route get "$target" 2>/dev/null | head -n 1 || true)"
    case "$route_line" in
      local\ *) reason="the collector address is routed as a local address" ;;
    esac
  fi

  SELF_INGEST_REASON="$reason"
}
# <<< self-ingest-guard

preflight() {
  echo "Preflight (no changes yet)..."
  ensure_root

  need python3
  need systemctl
  need journalctl
  need grep
  need sed
  need tee
  need cat
  need install
  need mktemp
  need mkdir
  need chmod
  need rm
  need cp
  need date
  need logger
  need sleep
  need uname
  need awk
  need head

  if [ "$MODE" = "full" ]; then
    need apt-get
    need dpkg-query
    need dpkg
    if ! grep_t -q 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null; then
      need debconf-set-selections
      need dpkg-reconfigure
    fi
  fi

  if [ -n "$MISSING" ]; then
    die "missing required tools:$MISSING. Install them and re-run; nothing was changed."
  fi
  echo "  privileges: ok"
  echo "  tools: ok"

  if [ "$MODE" = "full" ]; then
    echo "  package manager: apt-get/dpkg ok"
  fi

  health_check || die "collector health check failed ($COLLECTOR_HEALTH). Fix the address/token or start the collector; nothing was changed."
  echo "  collector: $COLLECTOR_HEALTH reachable"

  token_check_rc=0
  token_check || token_check_rc=$?
  if [ "$token_check_rc" -eq 3 ]; then
    prompt_for_ingest_token || exit 3
  elif [ "$token_check_rc" -ne 0 ]; then
    die "the collector did not answer an ingest check at $COLLECTOR_URL; nothing was changed."
  else
    echo "  ingest token: accepted"
  fi

  detect_self_ingest
  if [ -n "$SELF_INGEST_REASON" ]; then
    if [ "$FORCE" -ne 1 ]; then
      die "This host appears to be the collector itself. Installing a shipper here will ingest its own journal. Re-run with --force if that is intended. ($SELF_INGEST_REASON; nothing was changed.)"
    fi
    echo "  WARNING: installing on the collector host (--force given): $SELF_INGEST_REASON"
  fi
  echo ""
}

# ---------------------------------------------------------------------------
# Rollback scaffolding
# ---------------------------------------------------------------------------
INSTALL_COMPLETE=0
ROLLBACK_DONE=0
ROLLBACK_FAILURES=0
# Temp files of install_shipper (one holds the token until it is installed).
TMP_SHIP=""
TMP_ENV=""
TMP_UNIT=""
UNINSTALL_RUNNING=0
MUTATION_STARTED=0
UNIT_TOUCHED=0
AUDITD_ENABLED_BY_US=0
PRE_VARLIB=0

# Two records live in the state directory:
# * install-state: the host as the first install found it, for --uninstall.
#   Append-only: a key is written once, by the first run that sets it.
# * rollback/: the host as this run found it, for rollback when this run
#   fails. Taken at the start of every run, removed when the run succeeds.
#   rollback/run-changes lists what this run added, as it adds it.
SNAPSHOT_DIR="$STATE_DIR/rollback"

state_value() {
  # The value of key $1 in install-state ('' when absent).
  line="$(grep_root -m1 "^$1=" "$STATE_FILE" 2>/dev/null || true)"
  printf '%s' "${line#*=}"
}

record_original() {
  # record_original KEY VALUE: append KEY to install-state unless it is there.
  if as_root test -f "$STATE_FILE" && grep_root -q "^$1=" "$STATE_FILE" 2>/dev/null; then
    return 0
  fi
  printf '%s=%s\n' "$1" "$2" | tee_root -a "$STATE_FILE" >/dev/null
}

run_change() {
  # run_change KEY VALUE: note something this run is about to change.
  printf '%s=%s\n' "$1" "$2" | tee_root -a "$SNAPSHOT_DIR/run-changes" >/dev/null
}

snapshot_value() {
  # snapshot_value FILE KEY: the value of KEY in $SNAPSHOT_DIR/FILE.
  line="$(grep_root -m1 "^$2=" "$SNAPSHOT_DIR/$1" 2>/dev/null || true)"
  printf '%s' "${line#*=}"
}

snapshot_file() {
  # snapshot_file NAME PATH: keep a copy of PATH, or note that it is absent.
  if as_root test -e "$2"; then
    cp_root -p "$2" "$SNAPSHOT_DIR/$1"
  else
    : | tee_root "$SNAPSHOT_DIR/$1.absent" >/dev/null
  fi
}

restore_file() {
  # restore_file NAME PATH: put PATH back as the snapshot found it.
  if as_root test -e "$SNAPSHOT_DIR/$1"; then
    cp_root -p "$SNAPSHOT_DIR/$1" "$2"
  elif as_root test -e "$SNAPSHOT_DIR/$1.absent"; then
    rm_root -f "$2"
  fi
}

take_snapshot() {
  had_state_dir="$1"
  mkdir_root -p "$SNAPSHOT_DIR" || die "cannot create $SNAPSHOT_DIR"
  chmod_root 700 "$SNAPSHOT_DIR" || die "cannot chmod $SNAPSHOT_DIR"
  snapshot_file journald.conf "$JOURNALD_CONF" || die "cannot save $JOURNALD_CONF for rollback"
  snapshot_file unit "$UNIT_PATH" || die "cannot save $UNIT_PATH for rollback"
  snapshot_file env "$ENV_PATH" || die "cannot save $ENV_PATH for rollback"
  snapshot_file ship-journal.py "$SHIPPER_DIR/ship-journal.py" || die "cannot save the shipper for rollback"
  snapshot_file install-state "$STATE_FILE" || die "cannot save $STATE_FILE for rollback"
  had_shipper_dir=0
  if as_root test -e "$SHIPPER_DIR"; then had_shipper_dir=1; fi
  unit_was_active=0
  if sys is-active --quiet eventhorizon-ship-journal.service 2>/dev/null; then unit_was_active=1; fi
  unit_was_enabled=0
  if sys is-enabled --quiet eventhorizon-ship-journal.service 2>/dev/null; then unit_was_enabled=1; fi
  printf 'HAD_STATE_DIR=%s\nHAD_SHIPPER_DIR=%s\nUNIT_WAS_ACTIVE=%s\nUNIT_WAS_ENABLED=%s\n' \
    "$had_state_dir" "$had_shipper_dir" "$unit_was_active" "$unit_was_enabled" \
    | tee_root "$SNAPSHOT_DIR/snapshot.env" >/dev/null || die "cannot write the rollback snapshot"
}

prepare_state_dir() {
  # The state directory comes first: both records live in it.
  if as_root test -f "$SNAPSHOT_DIR/snapshot.env"; then
    echo "A previous run did not finish; putting back the state it found first."
    set +e
    ROLLBACK_FAILURES=0
    restore_snapshot
    set -e
    if [ "$ROLLBACK_FAILURES" -gt 0 ]; then
      die "could not restore the state the previous run found ($ROLLBACK_FAILURES step(s) failed)"
    fi
  fi
  PRE_VARLIB=0
  if as_root test -e "$STATE_DIR"; then PRE_VARLIB=1; fi
  mkdir_root -p "$STATE_DIR" || die "cannot create $STATE_DIR"
  chmod_root 700 "$STATE_DIR" || die "cannot chmod $STATE_DIR"
  take_snapshot "$PRE_VARLIB"
}

print_uninstall_hint() {
  echo "To uninstall/roll back everything this helper installs:"
  echo "  sudo bash event-horizon-configure-linux.sh --uninstall"
  echo "  (or re-download the script from the collector and run it with --uninstall)"
}

disable_auditd_if_ours() {
  # auditd.service ships RefuseManualStop=yes on some distros (CachyOS), so a
  # plain `systemctl stop` is refused.  Disable it, then signal the daemon if
  # it is still running.
  sys disable auditd >/dev/null 2>&1 || true
  if sys is-active auditd >/dev/null 2>&1; then
    sys stop auditd >/dev/null 2>&1 \
      || sys kill -s TERM auditd >/dev/null 2>&1 \
      || true
  fi
}

rollback_failed() {
  ROLLBACK_FAILURES=$((ROLLBACK_FAILURES + 1))
  echo "  WARNING: rollback step failed: $*" >&2
}

restore_snapshot() {
  # Put back what take_snapshot saved, and undo only what that run added.
  # Each failed step is counted; output stays visible.
  touched="$(snapshot_value run-changes UNIT_TOUCHED)"
  was_enabled="$(snapshot_value snapshot.env UNIT_WAS_ENABLED)"
  was_active="$(snapshot_value snapshot.env UNIT_WAS_ACTIVE)"
  if [ "$touched" = "1" ]; then
    sys stop eventhorizon-ship-journal.service >/dev/null || rollback_failed "stop eventhorizon-ship-journal.service"
    if [ "$was_enabled" != "1" ]; then
      sys disable eventhorizon-ship-journal.service >/dev/null || rollback_failed "disable eventhorizon-ship-journal.service"
    fi
  fi
  restore_file unit "$UNIT_PATH" || rollback_failed "restore $UNIT_PATH"
  restore_file env "$ENV_PATH" || rollback_failed "restore $ENV_PATH"
  restore_file ship-journal.py "$SHIPPER_DIR/ship-journal.py" || rollback_failed "restore $SHIPPER_DIR/ship-journal.py"
  if [ "$(snapshot_value snapshot.env HAD_SHIPPER_DIR)" != "1" ]; then
    rm_root -rf "$SHIPPER_DIR" || rollback_failed "remove $SHIPPER_DIR"
  fi
  if [ "$touched" = "1" ]; then
    sys daemon-reload >/dev/null || rollback_failed "systemctl daemon-reload"
    if [ "$was_enabled" = "1" ]; then
      sys enable eventhorizon-ship-journal.service >/dev/null || rollback_failed "enable eventhorizon-ship-journal.service"
    fi
    if [ "$was_active" = "1" ]; then
      sys restart eventhorizon-ship-journal.service >/dev/null || rollback_failed "restart eventhorizon-ship-journal.service"
    fi
  fi
  # snoopy: the preload line first, then the package. purge (not remove)
  # also drops the debconf answer that would enable the preload again.
  if [ "$(snapshot_value run-changes ADDED_SNOOPY_PRELOAD)" = "1" ] && grep_t -q 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null; then
    sed_root -i '/libsnoopy/d' "$PRELOAD_FILE" || rollback_failed "remove libsnoopy from $PRELOAD_FILE"
  fi
  if [ "$(snapshot_value run-changes INSTALLED_SNOOPY_PKG)" = "1" ]; then
    apt_get purge -y -qq snoopy >/dev/null || rollback_failed "apt-get purge snoopy"
  fi
  if [ "$(snapshot_value run-changes ENABLED_AUDITD)" = "1" ]; then
    disable_auditd_if_ours
  fi
  if [ "$(snapshot_value run-changes JOURNALD_CHANGED)" = "1" ]; then
    if restore_file journald.conf "$JOURNALD_CONF"; then
      echo "  restored $JOURNALD_CONF"
      sys restart systemd-journald >/dev/null || rollback_failed "restart systemd-journald"
    else
      rollback_failed "restore $JOURNALD_CONF"
    fi
  fi
  created_backup="$(snapshot_value run-changes JOURNALD_BACKUP_CREATED)"
  if [ -n "$created_backup" ]; then
    rm_root -f "$created_backup" || rollback_failed "remove $created_backup"
  fi
  if [ "$(snapshot_value run-changes CREATED_JOURNAL_DIR)" = "1" ]; then
    echo "  NOTE: this run created /var/log/journal, which keeps the journal on disk; it was left in place, because removing it deletes stored logs."
  fi
  restore_file install-state "$STATE_FILE" || rollback_failed "restore $STATE_FILE"
  if [ "$(snapshot_value snapshot.env HAD_STATE_DIR)" = "1" ]; then
    rm_root -rf "$SNAPSHOT_DIR" || rollback_failed "remove $SNAPSHOT_DIR"
  else
    rm_root -rf "$STATE_DIR" || rollback_failed "remove $STATE_DIR"
  fi
}

rollback() {
  set +e
  ROLLBACK_FAILURES=0
  echo "Rolling back this run's changes..."
  if as_root test -f "$SNAPSHOT_DIR/snapshot.env"; then
    restore_snapshot
  elif [ "$PRE_VARLIB" -eq 0 ]; then
    # Stopped before anything was saved: only the state directory is new.
    rm_root -rf "$STATE_DIR" || rollback_failed "remove $STATE_DIR"
  fi
  if [ "$ROLLBACK_FAILURES" -gt 0 ]; then
    echo "ERROR: rollback incomplete: $ROLLBACK_FAILURES step(s) failed; see the warnings above." >&2
  else
    echo "  rollback complete"
  fi
}

on_error() {
  echo "ERROR: command failed at line $1" >&2
}

remove_temp_files() {
  for tmp_file in "$TMP_SHIP" "$TMP_ENV" "$TMP_UNIT"; do
    [ -n "$tmp_file" ] && rm -f -- "$tmp_file" 2>/dev/null
  done
  return 0
}

on_exit() {
  rc=$?
  remove_temp_files
  if [ "$UNINSTALL_RUNNING" -eq 1 ]; then
    return 0
  fi
  if [ "$INSTALL_COMPLETE" -eq 1 ] || [ "$ROLLBACK_DONE" -eq 1 ]; then
    return 0
  fi
  if [ "$MUTATION_STARTED" -eq 0 ]; then
    echo ""
    echo "Preflight failed; nothing was changed."
    return 0
  fi
  ROLLBACK_DONE=1
  echo ""
  echo "Install did not complete (exit $rc)."
  rollback
  echo ""
  print_uninstall_hint
  if [ "$rc" -eq 0 ]; then rc=1; fi
  exit "$rc"
}

trap 'on_error $LINENO' ERR
trap on_exit EXIT

# ---------------------------------------------------------------------------
# journald.conf helpers
# ---------------------------------------------------------------------------
set_journald_option() {
  key="$1"
  value="$2"
  have grep || die "grep is required to edit $JOURNALD_CONF"
  if grep_t -Eq "^[#[:space:]]*${key}=" "$JOURNALD_CONF"; then
    have sed || die "sed is required to edit $JOURNALD_CONF"
    sed_root -i -E "s|^[#[:space:]]*${key}=.*|${key}=${value}|" "$JOURNALD_CONF" \
      || die "failed to set $key in $JOURNALD_CONF"
  else
    printf '%s=%s\n' "$key" "$value" | tee_root -a "$JOURNALD_CONF" >/dev/null \
      || die "failed to append $key to $JOURNALD_CONF"
  fi
}

configure_journald() {
  echo "[1/5] Enabling persistent journal..."
  if [ ! -f "$JOURNALD_CONF" ]; then
    echo "  $JOURNALD_CONF not found; leaving journald configuration untouched."
    return 0
  fi
  # The backup of journald.conf as the first install found it is for
  # --uninstall: it is made once and kept. Rollback of this run uses the
  # snapshot instead.
  first_backup="$(state_value JOURNALD_BACKUP)"
  if [ -n "$first_backup" ] && as_root test -f "$first_backup"; then
    echo "  keeping the backup from the first install: $first_backup"
  else
    journald_backup="${JOURNALD_CONF}.eh-backup.$(date_u +%Y%m%dT%H%M%SZ)"
    run_change JOURNALD_BACKUP_CREATED "$journald_backup" || die "cannot write the rollback snapshot"
    cp_root -p "$JOURNALD_CONF" "$journald_backup" \
      || die "cannot back up $JOURNALD_CONF"
    record_original JOURNALD_BACKUP "$journald_backup" || die "cannot write $STATE_FILE"
    record_original JOURNALD_HAD_FILE 1 || die "cannot write $STATE_FILE"
    echo "  backup: $journald_backup"
  fi

  run_change JOURNALD_CHANGED 1 || die "cannot write the rollback snapshot"
  if ! as_root test -d /var/log/journal; then
    run_change CREATED_JOURNAL_DIR 1 || die "cannot write the rollback snapshot"
    mkdir_root -p /var/log/journal || die "cannot create /var/log/journal"
    record_original JOURNAL_DIR_BY_US 1 || die "cannot write $STATE_FILE"
  fi
  if have systemd-tmpfiles; then
    as_root systemd-tmpfiles --create --prefix /var/log/journal >/dev/null 2>&1 || true
  fi

  set_journald_option Storage persistent
  set_journald_option SystemMaxUse 10G
  set_journald_option RateLimitIntervalSec 5s
  set_journald_option RateLimitBurst 10000

  sys restart systemd-journald || die "cannot restart systemd-journald"
  echo "  journald: persistent, 10G cap, rate limits 5s/10000"
}

# ---------------------------------------------------------------------------
# snoopy (full mode only; Debian package + debconf switch)
# ---------------------------------------------------------------------------
configure_snoopy() {
  if [ "$MODE" != "full" ]; then
    echo "[2/5] Skipping snoopy (journald-only mode)."
    echo "  Command-line/exec logging is unavailable without snoopy."
    return 0
  fi

  echo "[2/5] Installing snoopy (command-execution logging)..."
  if grep_t -q 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null; then
    echo "  snoopy preload already enabled"
  else
    # What this run adds is noted before it is added, so a rollback (or
    # --uninstall, from install-state) removes it and nothing that was there.
    if ! dpkg_query -W -f='${Status}' snoopy 2>/dev/null | grep_t -q 'install ok installed'; then
      run_change INSTALLED_SNOOPY_PKG 1 || die "cannot write the rollback snapshot"
      apt_get update -qq || die "apt-get update failed"
      apt_get install -y -qq snoopy || die "apt-get install snoopy failed"
      record_original SNOOPY_PKG_BY_US 1 || die "cannot write $STATE_FILE"
    fi
    run_change ADDED_SNOOPY_PRELOAD 1 || die "cannot write the rollback snapshot"

    # The Debian/Ubuntu package does NOT add libsnoopy to /etc/ld.so.preload
    # by default.  Enable it through the package's own debconf switch, which
    # is upgrade-safe.  These commands only exist on Debian-family hosts and
    # this branch is unreachable elsewhere.
    if have debconf-set-selections && have dpkg-reconfigure; then
      printf 'snoopy snoopy/install-ld-preload boolean true\n' | debconf_set || true
      dpkg_reconfigure --frontend=noninteractive snoopy >/dev/null 2>&1 || true
    else
      echo "  WARNING: debconf tools missing; enabling the preload hook directly."
    fi

    if ! grep_t -q 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null; then
      SNOOPY_SO=""
      if have dpkg; then
        SNOOPY_SO="$(dpkg_list -L snoopy 2>/dev/null | grep_t -m1 'libsnoopy\.so' || true)"
      fi
      if [ -n "$SNOOPY_SO" ]; then
        printf '%s\n' "$SNOOPY_SO" | tee_root -a "$PRELOAD_FILE" >/dev/null || true
      fi
    fi
    if grep_t -q 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null; then
      record_original SNOOPY_PRELOAD_BY_US 1 || die "cannot write $STATE_FILE"
    fi
  fi

  if ! grep_t -q 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null; then
    die "snoopy is installed but libsnoopy is not in $PRELOAD_FILE. Re-run with --journald-only to skip command-line logging."
  fi
  echo "  snoopy preload enabled: $(grep_t 'libsnoopy' "$PRELOAD_FILE" | head -n 1)"

  if [ -f /etc/snoopy.ini ] && have sed; then
__SNOOPY_EXTRA__
  fi
}

# ---------------------------------------------------------------------------
# Additional journal sources
# ---------------------------------------------------------------------------
configure_sources() {
  echo "[3/5] Enabling useful journal sources..."
  sys enable --now systemd-journald >/dev/null 2>&1 || true

  if have auditctl; then
    if sys is-active auditd >/dev/null 2>&1; then
      # Already running (possibly dependency-activated): not ours to touch.
      echo "  auditd already active; leaving it enabled"
    elif sys is-enabled auditd >/dev/null 2>&1; then
      echo "  auditd already enabled"
    else
      run_change ENABLED_AUDITD 1 || die "cannot write the rollback snapshot"
      if sys enable --now auditd >/dev/null 2>&1 && sys is-enabled auditd >/dev/null 2>&1; then
        AUDITD_ENABLED_BY_US=1
        record_original AUDITD_ENABLED_BY_US 1 || die "cannot write $STATE_FILE"
        echo "  auditd enabled (this helper will disable it on uninstall)"
      else
        echo "  auditd present but could not be enabled; continuing"
      fi
    fi
  else
    echo "  auditd not installed; journald covers auth/service/kernel events."
    if [ "$MODE" = "full" ]; then
      echo "  snoopy provides command-execution logging."
    fi
  fi
}

# ---------------------------------------------------------------------------
# Shipper install
# ---------------------------------------------------------------------------
install_shipper() {
  echo "[4/5] Installing the Event Horizon journald shipper..."

  TMP_SHIP="$(mktemp_t)" || die "mktemp failed"
  cat > "$TMP_SHIP" <<'PYEOF'
__SHIPPER_PY__
PYEOF
  mkdir_root -p "$SHIPPER_DIR" || die "cannot create $SHIPPER_DIR"
  install_root -m 0755 "$TMP_SHIP" "$SHIPPER_DIR/ship-journal.py" \
    || die "cannot install $SHIPPER_DIR/ship-journal.py"
  rm_t -f "$TMP_SHIP"

  TMP_ENV="$(mktemp_t)" || die "mktemp failed"
  (
    umask 077
    printf 'EH_COLLECTOR_URL=%s\nEH_COLLECTOR_TOKEN=%s\n' \
      "$COLLECTOR_URL" "$COLLECTOR_TOKEN" > "$TMP_ENV"
  )
  install_root -m 600 "$TMP_ENV" "$ENV_PATH" || die "cannot install $ENV_PATH"
  rm_t -f "$TMP_ENV"

  TMP_UNIT="$(mktemp_t)" || die "mktemp failed"
  cat > "$TMP_UNIT" <<'UNITEOF'
[Unit]
Description=Event Horizon journald -> collector shipper
After=network-online.target systemd-journald.service
Wants=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=-/etc/eventhorizon-linux.env
ExecStart=/usr/bin/env python3 /opt/event-horizon-linux/ship-journal.py
Restart=on-failure
RestartSec=5
StateDirectory=event-horizon-linux
StateDirectoryMode=0700
UMask=0077

[Install]
WantedBy=multi-user.target
UNITEOF
  run_change UNIT_TOUCHED 1 || die "cannot write the rollback snapshot"
  UNIT_TOUCHED=1
  install_root -m 0644 "$TMP_UNIT" "$UNIT_PATH" || die "cannot install $UNIT_PATH"
  rm_t -f "$TMP_UNIT"

  sys daemon-reload || die "systemctl daemon-reload failed"
  sys enable eventhorizon-ship-journal.service \
    || die "cannot enable eventhorizon-ship-journal.service"
  # Restart, not start: on a re-run the running shipper must load the new
  # code and env file.
  sys restart eventhorizon-ship-journal.service \
    || die "cannot start eventhorizon-ship-journal.service"
}

# ---------------------------------------------------------------------------
# Verify end to end
# ---------------------------------------------------------------------------
# The token reaches Python only through the environment of a subshell that
# ends with it: never on a command line (ps, /proc and snoopy show those),
# and never exported to the rest of this script. `VAR=value func` would
# leave it exported in POSIX mode; `env VAR=value cmd` puts it in argv.
token_check() {
  (
    export EH_COLLECTOR_TOKEN="$COLLECTOR_TOKEN"
    exec python3 - "$COLLECTOR_URL" "$LOCAL_HOSTNAME"
  ) <<'PYEOF'
__TOKEN_CHECK_PY__
PYEOF
}

# A rejected (or missing) ingest key can be replaced without downloading a
# new script: prompt for a key the operator copied from the collector UI,
# validate it with the same probe token_check uses, and continue. Only an
# attached terminal is prompted; scripts run by automation or the systemd
# shipper never block on input.
prompt_for_ingest_token() {
  if [ "$#" -ge 1 ]; then
    reason="$1"
  else
    reason="the collector rejected this script's ingest key"
  fi
  echo "ERROR: $reason." >&2
  echo "In the Event Horizon UI, open Linux Helper -> Generate Script (this mints a key)," >&2
  echo "then open Ingest keys -> Show -> Copy, and paste the key here." >&2
  if [ ! -t 0 ]; then
    echo "No terminal is attached to prompt for a key. Re-run this script interactively, or download a new script while signed in. Nothing was changed." >&2
    return 1
  fi
  while :; do
    printf 'Paste the ingest key (blank to abort): ' >&2
    pasted=""
    IFS= read -r pasted || return 1
    pasted="${pasted%$'\r'}"
    if [ -z "$pasted" ]; then
      echo "No key pasted; aborting. Nothing was changed." >&2
      return 1
    fi
    case "$pasted" in
      *[!A-Za-z0-9._~+/=-]*)
        echo "That key has characters an ingest key cannot contain (allowed: A-Z a-z 0-9 . _ ~ + / = -). Try again." >&2
        continue
        ;;
    esac
    COLLECTOR_TOKEN="$pasted"
    prompt_rc=0
    token_check || prompt_rc=$?
    if [ "$prompt_rc" -eq 0 ]; then
      echo "  ingest token: accepted"
      return 0
    fi
    if [ "$prompt_rc" -eq 3 ]; then
      echo "That key was rejected, check you copied the full key and try again." >&2
      continue
    fi
    echo "ERROR: the collector did not answer an ingest check at $COLLECTOR_URL; nothing was changed." >&2
    return 1
  done
}

probe_post() {
  (
    export EH_COLLECTOR_TOKEN="$COLLECTOR_TOKEN"
    exec python3 - "$COLLECTOR_URL" "$LOCAL_HOSTNAME"
  ) <<'PYEOF'
__VERIFY_POST_PY__
PYEOF
}

probe_poll() {
  (
    export EH_COLLECTOR_TOKEN="$COLLECTOR_TOKEN"
    exec python3 - "$COLLECTOR_URL" "$LOCAL_HOSTNAME" "$1"
  ) <<'PYEOF'
__VERIFY_POLL_PY__
PYEOF
}

verify_install() {
  echo "[5/5] Verifying..."
  ACTIVE="$(sys is-active eventhorizon-ship-journal.service 2>/dev/null || true)"
  [ "$ACTIVE" = "active" ] || die "eventhorizon-ship-journal.service is not active"
  echo "  journald: $(sys is-active systemd-journald 2>/dev/null || true)"
  echo "  shipper:  $ACTIVE"
  if [ "$MODE" = "full" ]; then
    echo "  snoopy preload: $(grep_t -c 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null || echo 0)"
  fi

  # Synthetic event: proves the collector accepts events from this envelope
  # with the same URL/token, and that the stored level/timestamp are right.
  probe_post

  # Real path: logger -> journald -> shipper -> collector.  The shipper flushes
  # every EH_INTERVAL seconds; SIGHUP asks it to flush immediately.  SIGHUP is
  # sent to the MAIN process only (--kill-whom=main): signalling the whole
  # control group also kills the journalctl child, which loses the probe.
  # Retry with a fresh probe because `journalctl -f` attaches asynchronously
  # and there is a startup race on a fast first install.
  have logger || die "logger is required for the real-path probe"
  PROBE_OK=0
  PROBE_ATTEMPT=1
  while [ "$PROBE_ATTEMPT" -le 3 ]; do
    PROBE_ID="$(py3 -c 'import uuid; print(uuid.uuid4())')" || die "cannot generate probe id"
    logger -t eventhorizon-onboarding "probe $PROBE_ID" || die "logger failed"
    sys kill -s HUP --kill-whom=main eventhorizon-ship-journal.service >/dev/null 2>&1 \
      || sys restart eventhorizon-ship-journal.service >/dev/null 2>&1 \
      || true
    if probe_poll "$PROBE_ID"; then
      PROBE_OK=1
      break
    fi
    echo "  probe attempt $PROBE_ATTEMPT was not observed yet; retrying..."
    sleep 1
    PROBE_ATTEMPT=$((PROBE_ATTEMPT + 1))
  done
  [ "$PROBE_OK" -eq 1 ] || die "real-path probe failed after 3 attempts"
}

# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------
do_uninstall() {
  echo "=== Event Horizon - Linux uninstall ==="
  ensure_root

  MISSING=""
  need rm
  need grep
  if [ -n "$MISSING" ]; then
    die "missing required tools:$MISSING; nothing was removed."
  fi

  # install-state records the host as the first install found it. It is
  # 0700 root: read it through sudo, otherwise an unprivileged invocation sees
  # "file not found" and silently skips what it records.
  BACKUP="$(state_value JOURNALD_BACKUP)"
  AUDITD_BY_US=0
  if [ "$(state_value AUDITD_ENABLED_BY_US)" = "1" ]; then AUDITD_BY_US=1; fi
  SNOOPY_PKG_BY_US="$(state_value SNOOPY_PKG_BY_US)"
  SNOOPY_PRELOAD_BY_US="$(state_value SNOOPY_PRELOAD_BY_US)"
  JOURNAL_DIR_BY_US="$(state_value JOURNAL_DIR_BY_US)"
  if [ -z "$BACKUP" ]; then
    # No record (an older install): the oldest backup is from before the
    # first install, so take the first in timestamp order.
    for candidate in /etc/systemd/journald.conf.eh-backup.*; do
      [ -e "$candidate" ] || continue
      BACKUP="$candidate"
      break
    done
  fi

  echo "Stopping and removing the shipper..."
  if have systemctl; then
    sys disable --now eventhorizon-ship-journal.service >/dev/null 2>&1 || true
  fi
  rm_root -f "$UNIT_PATH" || true
  rm_root -f "$ENV_PATH" || true
  rm_root -rf "$SHIPPER_DIR" || true
  if have systemctl; then
    sys daemon-reload >/dev/null 2>&1 || true
  fi

  echo "Removing what this helper added for snoopy (Debian family only)..."
  if [ "$DEBIAN_FAMILY" -eq 1 ]; then
    snoopy_installed=0
    if have dpkg-query && dpkg_query -W -f='${Status}' snoopy 2>/dev/null | grep_t -q 'install ok installed'; then
      snoopy_installed=1
    fi
    # Only what the first install recorded as its own: the preload line
    # first, then the package (purge also drops the debconf answer that would
    # enable the preload again). A snoopy that was there before stays.
    if [ "$SNOOPY_PRELOAD_BY_US" = "1" ] && grep_t -q 'libsnoopy' "$PRELOAD_FILE" 2>/dev/null; then
      if have sed; then
        sed_root -i '/libsnoopy/d' "$PRELOAD_FILE" || echo "  WARNING: could not edit $PRELOAD_FILE"
        echo "  removed the libsnoopy line from $PRELOAD_FILE"
      else
        echo "  WARNING: sed not found; remove the libsnoopy line from $PRELOAD_FILE manually."
      fi
    fi
    if [ "$SNOOPY_PKG_BY_US" = "1" ] && [ "$snoopy_installed" -eq 1 ]; then
      if have apt-get; then
        apt_get purge -y -qq snoopy >/dev/null 2>&1 \
          || echo "  WARNING: could not remove snoopy; remove it manually (apt-get purge snoopy)."
      else
        echo "  WARNING: apt-get not found; remove snoopy manually."
      fi
    elif [ "$snoopy_installed" -eq 1 ]; then
      echo "  snoopy was not installed by this helper (or by an older version that kept no record), so it stays."
      echo "  To remove it: sudo sed -i '/libsnoopy/d' $PRELOAD_FILE && sudo apt-get purge snoopy"
    fi
  else
    echo "  not a Debian-family host; snoopy was never installed by this helper."
  fi

  if [ "$AUDITD_BY_US" -eq 1 ] && have systemctl; then
    disable_auditd_if_ours
    echo "  auditd disabled (this helper enabled it)"
  fi

  echo "Restoring journald configuration..."
  if [ -n "$BACKUP" ] && [ -f "$BACKUP" ] && [ -f "$JOURNALD_CONF" ]; then
    if cp_root -p "$BACKUP" "$JOURNALD_CONF"; then
      if have cmp && cmp_t -s "$BACKUP" "$JOURNALD_CONF"; then
        echo "  restored $JOURNALD_CONF (byte-identical to the backup)"
        rm_root -f "$BACKUP" || true
      else
        echo "  restored $JOURNALD_CONF; backup retained at $BACKUP"
      fi
      if have systemctl; then
        sys restart systemd-journald >/dev/null 2>&1 || echo "  WARNING: could not restart systemd-journald"
      fi
    else
      echo "  WARNING: could not restore $JOURNALD_CONF from $BACKUP" >&2
    fi
  else
    echo "  no journald.conf backup found; leaving the current configuration in place."
  fi

  if [ "$JOURNAL_DIR_BY_US" = "1" ]; then
    echo "  NOTE: this helper created /var/log/journal, which keeps the journal on disk even with"
    echo "  Storage=auto. To make it volatile again (this deletes stored logs):"
    echo "    sudo rm -rf /var/log/journal && sudo systemctl restart systemd-journald"
  fi

  rm_root -rf "$STATE_DIR" || true
  echo ""
  echo "Uninstall complete."
  echo "  - removed $UNIT_PATH"
  echo "  - removed $ENV_PATH"
  echo "  - removed $SHIPPER_DIR"
  echo "  - removed $STATE_DIR"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if [ "$UNINSTALL" -eq 1 ]; then
  UNINSTALL_RUNNING=1
  do_uninstall
  exit 0
fi

if [ "$TOKEN_REQUIRED" = "1" ] && [ -z "$COLLECTOR_TOKEN" ]; then
  prompt_for_ingest_token "this collector requires an ingest token, and this script was downloaded without it" || exit 3
fi

preflight

MUTATION_STARTED=1
# First the state directory and a snapshot of everything this run may
# change, so a failure puts the host back as this run found it.
prepare_state_dir
configure_journald
configure_snoopy
configure_sources
install_shipper
verify_install

# Success: the snapshot of the state before this run is no longer needed.
rm_root -rf "$SNAPSHOT_DIR" || echo "  WARNING: could not remove $SNAPSHOT_DIR" >&2
INSTALL_COMPLETE=1
echo ""
echo "Done. Useful checks:"
echo "  sudo systemctl status eventhorizon-ship-journal"
echo "  sudo journalctl -u eventhorizon-ship-journal -n 20"
if [ "$MODE" = "full" ]; then
  echo "  journalctl -t snoopy -n 10   # after a new login/shell"
else
  echo "  journald-only: command-line/exec logging is unavailable without snoopy."
fi
echo ""
echo "The shipper flushes every 2.0 seconds by default (EH_INTERVAL) even on a quiet host."
echo "The collector stores every event it receives. Only explicit, content-specific"
echo "drop rules filter known noise; repeated events are not collapsed."
echo ""
print_uninstall_hint
echo ""
if [ -n "$COLLECTOR_TOKEN" ]; then
  echo "This script contains the collector's ingest token. Delete it now:"
  case "$0" in
    */*|*.sh) printf '  rm -f -- %q\n' "$0" ;;
    *) echo "  remove the downloaded script file" ;;
  esac
  echo ""
fi
echo "=== Setup Complete ==="
'''


def _snoopy_extra(profile: str) -> str:
    """Return the snoopy.ini adjustment block for the given profile."""
    if profile == "investigate":
        return textwrap.dedent("""\
                sed_root -i 's/^#\\?snoopy\\.syslog_priority.*/snoopy.syslog_priority = LOG_INFO/' /etc/snoopy.ini || true
                sed_root -i 's/^#\\?snoopy\\.filter_chain.*/snoopy.filter_chain = exclude_spawns_of:snoopy/' /etc/snoopy.ini || true
            """).rstrip("\n")
    return textwrap.dedent("""\
            # Baseline profile: keep snoopy's default configuration.  Adjust
            # /etc/snoopy.ini if you want to exclude noisy commands.
            :
        """).rstrip("\n")


def generate_linux_script(
    collector_ip: str,
    collector_port: str = "8000",
    token: str = "",
    profile: str = "baseline",
    collector_hostname: str = "",
    scheme: str = "http",
    token_required: bool | None = None,
) -> str:
    """Generate the bash script a user runs on a Linux host.

    The script detects the distro at run time and picks full (Debian family)
    or journald-only mode.  ``scheme`` comes from the collector's public URL
    so HTTPS deployments get an HTTPS script.

    ``token_required`` says whether the collector requires an ingest token
    (``None`` means "if ``token`` is set").  A script that needs a token it
    was not given exits 3 before preflight, so nothing changes.

    Raises ValueError unless the address, host name and token pass
    app.helper_inputs. Placeholders are filled in one pass, so a value can
    never pull in another placeholder's text.
    """
    scheme = (scheme or "http").strip().lower()
    if scheme not in ("http", "https"):
        scheme = "http"
    endpoint = CollectorEndpoint(scheme, collector_ip, collector_port)
    hostname = normalize_host(collector_hostname) if collector_hostname else ""
    token = require_embeddable_token(_clean_secret(token))
    if token_required is None:
        token_required = bool(token)

    replacements = {
        "__COLLECTOR_BASE__": _sh_quote(endpoint.base_url),
        "__COLLECTOR_HOST__": _sh_quote(endpoint.host),
        "__COLLECTOR_HOSTNAME__": _sh_quote(hostname),
        "__COLLECTOR_TOKEN__": _sh_quote(token),
        "__TOKEN_REQUIRED__": "1" if token_required else "0",
        "__SNOOPY_EXTRA__": _snoopy_extra(profile),
        "__SHIPPER_PY__": SHIPPER_PY.rstrip("\n"),
        "__VERIFY_POST_PY__": VERIFY_POST_PY.rstrip("\n"),
        "__VERIFY_POLL_PY__": VERIFY_POLL_PY.rstrip("\n"),
        "__TOKEN_CHECK_PY__": TOKEN_CHECK_PY.rstrip("\n"),
    }
    return substitute_once(_SCRIPT_TEMPLATE, replacements)


def get_instructions() -> list[str]:
    return [
        "Run the downloaded script with sudo on the Linux machine. It supports Debian/Ubuntu (journald + snoopy command logging + shipper) and Arch/CachyOS/Fedora/RHEL (journald + shipper only). The distro is detected from /etc/os-release before anything changes; non-Debian hosts automatically use journald-only mode and never run apt-get, dpkg, or debconf.",
        "Preflight checks privileges, required tools, the package manager (Debian only), and collector reachability (GET /api/v1/health must return 2xx). If any check fails, the script aborts with zero changes.",
        "It backs up /etc/systemd/journald.conf once, before the first install changes it, and enables persistent storage (10G cap, 5s/10000 rate limits). Each run first saves a snapshot of everything it may change; if the run fails, the trap puts the host back as that run found it, so a failed re-run leaves a working install as it was.",
        "Debian/Ubuntu only: it installs snoopy, which logs executed commands (the closest equivalent to Windows 4688 process creation) through /etc/ld.so.preload. snoopy only sees dynamically linked programs; statically linked binaries and confined snap applications do not load libsnoopy.so and are not logged.",
        "It installs the Event Horizon journald shipper as eventhorizon-ship-journal.service. The shipper flushes every EH_INTERVAL seconds (2s default) and on SIGTERM, keeps a cursor in /var/lib/event-horizon-linux/cursor, filters its own unit to avoid self-ingest, and derives host metadata (IP/OS/version) without relying on Debian-only hostname flags.",
        "Verification is end-to-end: it posts a synthetic event (with timestamp and priority 6), reads it back from the collector, then writes a logger probe and polls the collector for that probe UUID, requiring the stored level to be info and the timestamp to be populated.",
        "Uninstall with: sudo bash event-horizon-configure-linux.sh --uninstall. It stops/removes the unit, env file, /opt and /var/lib state, removes snoopy and its preload line on Debian only if this helper installed them, reverts auditd only if this helper enabled it, and restores journald.conf as the first install found it.",
    ]
