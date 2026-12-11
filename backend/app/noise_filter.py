"""
Event noise filtering for Event Horizon.

Goal: a 40k-events/hour firehose of mostly-informational junk (package timers,
the shipper's own log chatter) should not blow up the dashboard DB, while
every event that could matter as evidence is stored.

One mechanism: an INGRESS FILTER drops known housekeeping noise before it is
stored (``WELC_NOISE_FILTER_ENABLED``).  Every event that passes it is stored.
Nothing is deduplicated: two identical events are two rows.
"""
from __future__ import annotations

import re
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Severity/utility tier: events at or above this are ALWAYS kept.
# ---------------------------------------------------------------------------
ALWAYS_KEEP_LEVELS = {"warning", "error", "critical", "verbose"}

# Security/ops categories that are always kept regardless of level.
ALWAYS_KEEP_CATEGORIES = {
    "linux.ssh", "linux.auth", "linux.privilege", "linux.kernel",
    "linux.device", "linux.process",
}

# ---------------------------------------------------------------------------
# Linux noise: drop-in-full (housekeeping / self-chatter units)
# ---------------------------------------------------------------------------
LINUX_DROP_UNITS_EXACT = {
    "eventhorizon-ship-journal.service",     # the collector's own log chatter (27k events!)
    "init.scope",                            # PID1 management
    "systemd-tmpfiles-setup.service",
    "systemd-tmpfiles-setup-dev.service",
    "systemd-tmpfiles-clean.service",
    "systemd-sysusers.service",
    "systemd-random-seed.service",
    "systemd-update-utmp.service",
    "systemd-update-utmp-runlevel.service",
    "systemd-remount-fs.service",
    "systemd-journal-flush.service",
    "systemd-journald.service",
    "systemd-modules-load.service",
    "systemd-sysctl.service",
    "systemd-vconsole-setup.service",
    "secureboot-db.service",                 # 5k of routine secureboot refresh
    "fstrim.service", "fstrim.timer",
    "man-db.service", "man-db.timer",
    "cups-browsed.service", "cups.service",
    "motd-news.service", "motd-news.timer",
    "update-notifier-download.service", "update-notifier-download.timer",
    "esm-cache.service",
    "apt-news.service", "apt-news.timer",
    "apt-daily-upgrade.service", "apt-daily-upgrade.timer",
    "apt-daily.service", "apt-daily.timer",
    "anacron.service", "anacron.timer",
    "snapd.*",
}

LINUX_DROP_UNIT_PREFIX = {
    "user@",        # per-user session management (logind handles session events)
    "session-",     # individual user sessions (logind messages are kept separately)
    "snapd.",
    "getty@",
    "serial-getty@",
}

# Linux self-noise: snoopy process.exec where the executed command belongs to
# the collector's own shipper / shell plumbing, or generic boring commands.
_SELF_NOISE_RE = re.compile(
    r"(journalctl -o json|/opt/event-horizon-linux/ship-journal|"
    r"python3 /opt/event-horizon-linux|systemctl.*is-active|"
    r"hostname -I)"
)

# Generic boring automation noise in snoopy logs (drop if category process.exec).
_AUTOMATION_NOISE_RE = re.compile(
    r"(run-parts|/etc/cron|check-new-release|apt-get -y|apt update|"
    r"snap refresh|systemctl daemon-reload)"
)


# ---------------------------------------------------------------------------
# Windows-shaped sources.
# ---------------------------------------------------------------------------
# The empty string preserves today's behaviour for legacy clients that omit
# source_type (they are treated as Windows). Any other non-empty source_type
# (net_sensor, suricata, pcap, ...) is a pass-through source: no drop rules.
# Windows events have no drop rules: the earlier ones compared the channel
# with provider names, so they matched no event from any bundled sender, and
# if repaired they would have dropped Task Scheduler events, which are
# evidence.
WINDOWS_SOURCE_TYPES = ("windows", "", "win", "windows_eventlog", "wineventlog")


def _looks_suspicious(message: Optional[str]) -> bool:
    """If content has attacker-ish patterns, always keep even if info."""
    if not message:
        return False
    m = message.lower()
    needles = (
        "powershell -enc", "-encodedcommand", "invoke-", "downloadstring",
        "downloadfile", "iwr ", "iex ", "mimikatz", "frombase64string",
        "schtasks", "wmi win32_process", "bypass", "-nop -w hidden",
        "rundll32", "regsvr32", "certutil -urlcache",
    )
    return any(n in m for n in needles)


def _level_value(level: Optional[str]) -> str:
    lv = str(level or "info").lower().strip()
    if lv == "information":
        return "info"
    return lv


def should_store(
    *,
    source_type: str = "windows",
    channel: str = "",
    provider: str = "",
    event_id: Any = None,
    level: Optional[str] = "info",
    category: str = "",
    event_type: str = "",
    message: str = "",
) -> tuple[bool, str]:
    """Decide whether an incoming event should be stored.

    Returns (store, reason). Every event this keeps is stored; there is no
    deduplication.
    """
    lv = _level_value(level)
    cat = (category or "").lower()
    msg = message or ""
    st = (source_type or "").lower()

    # 0. Always keep anything important, regardless of channel/unit. This
    #    must come FIRST so a warning/error or suspicious line is never dropped
    #    by the housekeeping rules below (e.g. an error in apt-daily).
    if lv in ALWAYS_KEEP_LEVELS:
        return True, "level>=warning"
    if _looks_suspicious(msg):
        return True, "suspicious content"

    # 1. Linux housekeeping units / self-noise / automation -> drop.
    if st.startswith("linux"):
        unit_l = (channel or "").lower()
        is_snoopy_exec = cat == "linux.process"
        # The unit rules drop routine chatter by where it was logged. They
        # never drop a security category: sudo, su and the account tools run
        # inside the user's login session, so their entries carry the
        # session-*.scope unit, and snoopy's command lines live there too.
        security = cat in ALWAYS_KEEP_CATEGORIES
        if unit_l in LINUX_DROP_UNITS_EXACT and not security:
            return False, f"housekeeping unit: {unit_l}"
        for p in LINUX_DROP_UNIT_PREFIX:
            if unit_l.startswith(p) and not security:
                return False, f"housekeeping unit prefix: {p}*"
        # shipper self-noise via snoopy.
        if is_snoopy_exec and _SELF_NOISE_RE.search(msg):
            return False, "shipper self-noise"
        # routine automation exec noise.
        if is_snoopy_exec and _AUTOMATION_NOISE_RE.search(msg):
            return False, "automation noise"

    # 2. Anything in a security/ops category is kept.
    if cat in ALWAYS_KEEP_CATEGORIES:
        return True, "security/ops category"

    # 3. Windows events are kept.  Unknown / sensor / custom source types
    #    pass through untouched: no drop rules.
    if st not in WINDOWS_SOURCE_TYPES and not st.startswith("linux"):
        return True, "sensor source passthrough"

    return True, "keep"


# ---------------------------------------------------------------------------
# Shared helpers.
# ---------------------------------------------------------------------------
# Channel values that only say "the sender did not tell us".
_DEFAULTED_CHANNELS = {"", "forwardedevents"}


def _to_int(value: Any) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Evidence class: which events retention keeps for the long (important) tier.
# ---------------------------------------------------------------------------
EVIDENCE = "evidence"
STANDARD = "standard"

# Windows channels that carry the security record (exact names, lower-cased).
EVIDENCE_CHANNELS = {
    "security",
    "microsoft-windows-sysmon/operational",
    "microsoft-windows-powershell/operational",
    "windows powershell",
    "microsoft-windows-taskscheduler/operational",
    "microsoft-windows-windows defender/operational",
}
# System events that record persistence or tampering.
EVIDENCE_SYSTEM_EVENT_IDS = {7045, 7040, 104}


def evidence_class(
    *,
    source_type: str = "windows",
    channel: str = "",
    event_id: Any = None,
    category: str = "",
    message: str = "",
    ioc_hit: bool = False,
) -> str:
    """"evidence" or "standard" for one event.

    Evidence: the Windows security channels above, System 7045/7040/104, a
    Windows event whose channel is missing or defaulted, the Linux security
    and process categories, anything that looks suspicious, and any event
    that matched an indicator of compromise.  Retention keeps evidence (and
    every warning-or-higher event) for the important tier.
    """
    if ioc_hit or _looks_suspicious(message):
        return EVIDENCE
    if (category or "").lower() in ALWAYS_KEEP_CATEGORIES:
        return EVIDENCE
    st = (source_type or "").lower()
    if st in WINDOWS_SOURCE_TYPES:
        channel_l = (channel or "").strip().lower()
        if channel_l in EVIDENCE_CHANNELS or channel_l in _DEFAULTED_CHANNELS:
            return EVIDENCE
        if channel_l == "system" and _to_int(event_id) in EVIDENCE_SYSTEM_EVENT_IDS:
            return EVIDENCE
    return STANDARD
