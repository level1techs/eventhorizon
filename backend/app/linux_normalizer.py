"""
Linux event normalizer — gives Linux (journald + snoopy) events the same
semantic shape Windows events get from their channel/event-ID mapping.

Windows uses channel (`Security`, `System`, `Sysmon/Operational`) + Windows
Event IDs to derive an observation category (`windows.logon`, `windows.audit`,
...). Linux has no equivalent native taxonomy, so we derive a stable category
and event-type from the journald unit, syslog identifier, process name, and
message patterns.

Also fixes two Linux-specific data-shape problems vs Windows:
  - `event_id` is NOT the syslog priority. For Linux we ship a meaningful,
    stable per-type code (see EVENT_TYPE_CODES) so the UI's `#<id>` column is
    useful, and keep the raw syslog priority in `parsed_json.priority`.
  - `level` is mapped to the same string severity vocabulary the Windows path
    stores (critical/error/warning/info/verbose), derived from syslog priority
    0..7 plus semantic overrides (e.g. a failed sudo auth is "error" even at
    priority 5).
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

# ---------------------------------------------------------------------------
# Categories (mirror of the Windows `windows.*` taxonomy, Linux-flavoured)
# ---------------------------------------------------------------------------
CAT_SSH = "linux.ssh"            # sshd, ssh connections/auth
CAT_AUTH = "linux.auth"          # pam, login, su/sudo auth outcomes, account changes
CAT_PRIVILEGE = "linux.privilege"  # sudo / pkexec execution
CAT_KERNEL = "linux.kernel"      # kernel lines
CAT_TASK = "linux.task"          # cron, systemd timers, at, anacron
CAT_PROCESS = "linux.process"    # snoopy / process execution
CAT_PACKAGE = "linux.package"    # apt/dpkg/snap updates
CAT_SYSTEM = "linux.system"      # systemd services, sessions, general
CAT_DEVICE = "linux.device"      # udev / USB / hardware
CAT_UNKNOWN = "linux.unknown"


# Stable, human-meaningful "event id" codes for the flat `event_id` column.
# The Windows path uses real Windows event IDs; Linux gets stable codes in a
# disjoint range (1_000_000+) so the two never collide.
EVENT_TYPE_CODES: dict[str, int] = {
    "ssh.connection": 1_000_001,
    "ssh.auth_ok": 1_000_002,
    "ssh.auth_fail": 1_000_003,
    "ssh.session": 1_000_004,
    "auth.logon": 1_000_101,
    "auth.logoff": 1_000_102,
    "auth.fail": 1_000_103,
    "auth.account_change": 1_000_104,
    "sudo.exec": 1_000_201,
    "sudo.fail": 1_000_202,
    "kernel.message": 1_000_301,
    "kernel.oom": 1_000_302,
    "kernel.hardware": 1_000_303,
    "task.cron": 1_000_401,
    "task.timer": 1_000_402,
    "task.anacron": 1_000_403,
    "process.exec": 1_000_501,
    "process.fail": 1_000_502,
    "package.install": 1_000_601,
    "package.remove": 1_000_602,
    "package.update": 1_000_603,
    "udev.event": 1_000_701,
    "usb.attach": 1_000_702,
    "usb.detach": 1_000_703,
    "service.start": 1_000_801,
    "service.stop": 1_000_802,
    "service.fail": 1_000_803,
    "system.session": 1_000_901,
    "system.message": 1_000_902,
    "system.time": 1_000_903,
    "unknown": 1_000_999,
}

# ---------------------------------------------------------------------------
# syslog priority (0..7) -> severity vocabulary (matches Windows storage)
# ---------------------------------------------------------------------------
PRIORITY_TO_LEVEL: dict[int, str] = {
    0: "critical",  # emerg
    1: "critical",  # alert
    2: "critical",  # crit
    3: "error",     # err
    4: "warning",   # warning
    5: "info",      # notice
    6: "info",      # info
    7: "verbose",   # debug
}

_PATTERN_CACHE: dict[str, "re.Pattern"] = {}


def _rx(pattern: str) -> "re.Pattern":
    p = _PATTERN_CACHE.get(pattern)
    if p is None:
        p = re.compile(pattern, re.IGNORECASE)
        _PATTERN_CACHE[pattern] = p
    return p


def _contains(haystack: Optional[str], *needles: str) -> bool:
    if not haystack:
        return False
    h = haystack.lower()
    return any(n in h for n in needles)


# Tools that change local accounts, groups or passwords.  Run by hand they
# log from the user's login session, so only the identifier tells them apart.
ACCOUNT_TOOLS = frozenset({
    "passwd", "chpasswd", "chage", "chsh", "chfn", "newusers",
    "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "gpasswd",
})


def classify(unit: str = "", syslog_id: str = "", comm: str = "",
             message: str = "", prio: int = 6) -> tuple[str, str]:
    """Return (category, event_type) for a journald/snoopy entry.

    Order matters: most specific rules first.
    """
    u = (unit or "").lower()
    s = (syslog_id or "").lower()
    c = (comm or "").lower()
    m = (message or "").lower()

    # --- sshd / ssh ---
    if _contains(u, "ssh") or s == "sshd":
        # Only an accepted authentication is a login. "Connection from"
        # (logged before authentication at sshd's VERBOSE level),
        # "Disconnected from" and "Received disconnect from" reach the
        # connection rules below.
        if _rx(r"accepted (publickey|password|keyboard-interactive)"
               ).search(message or ""):
            return CAT_SSH, "ssh.auth_ok"
        if _rx(r"failed (publickey|password|keyboard-interactive)|invalid user|authentication failure"
               ).search(message or ""):
            return CAT_SSH, "ssh.auth_fail"
        if _rx(r"session (opened|started)|new session").search(message or ""):
            return CAT_SSH, "ssh.session"
        if _rx(r"disconnect(ed|ion)?|closed|session closed|\bconnect(ed|ion)? from").search(message or ""):
            return CAT_SSH, "ssh.connection"
        return CAT_SSH, "ssh.connection"

    # --- sudo / privilege ---
    if s in ("sudo", "sudoedit", "pkexec") or _contains(u, "sudo"):
        if _rx(r"failed|incorrect password|not in the sudoers|command not allowed"
               ).search(message or ""):
            return CAT_PRIVILEGE, "sudo.fail"
        if _rx(r":\s*\S+\s*;\s*user=").search(message or ""):
            return CAT_PRIVILEGE, "sudo.exec"
        return CAT_PRIVILEGE, "sudo.exec"

    # --- pam / login / auth ---
    if s in ("login", "su", "runuser", "systemd-logind") or _contains(u, "login", "logind"):
        if _rx(r"authentication failure|failed|invalid").search(message or ""):
            return CAT_AUTH, "auth.fail"
        if _rx(r"session (opened|started)|opened for user").search(message or ""):
            return CAT_AUTH, "auth.logon"
        if _rx(r"session (closed|removed)|logged out|closing").search(message or ""):
            return CAT_AUTH, "auth.logoff"
        return CAT_AUTH, "auth.logon"

    # --- local accounts, groups and passwords ---
    if s in ACCOUNT_TOOLS:
        if _rx(r"authentication failure|failed|invalid").search(message or ""):
            return CAT_AUTH, "auth.fail"
        return CAT_AUTH, "auth.account_change"

    # --- kernel ---
    if u == "kernel" or s == "kernel" or c == "kernel":
        if _rx(r"out of memory|oom-kill|killed process").search(message or ""):
            return CAT_KERNEL, "kernel.oom"
        if _rx(r"usb|thunderbolt|pcie|nvme|ata[0-9.]+|i2c").search(message or ""):
            return CAT_KERNEL, "kernel.hardware"
        return CAT_KERNEL, "kernel.message"

    # --- cron / timers / anacron ---
    if _contains(u, "cron", "timer", "anacron") or s in ("cron", "crond", "anacron", "systemd-timer"):
        if _contains(u, "anacron") or s == "anacron":
            return CAT_TASK, "task.anacron"
        if _contains(u, "timer") or s == "systemd-timer":
            return CAT_TASK, "task.timer"
        return CAT_TASK, "task.cron"

    # --- snoopy process execution ---
    if s == "snoopy" or _rx(r"^\[(login|uid):").search(message or ""):
        return CAT_PROCESS, "process.exec"

    # --- package managers ---
    if _contains(u, "apt-daily", "apt-news", "packagekit", "unattended-upgr") or s in (
        "apt", "dpkg", "snapd", "packagekitd"):
        if _rx(r"install|unpacking|setting up|upgrade").search(message or ""):
            return CAT_PACKAGE, "package.install"
        if _rx(r"remove|deconfigure").search(message or ""):
            return CAT_PACKAGE, "package.remove"
        return CAT_PACKAGE, "package.update"

    # --- udev / device ---
    if _contains(u, "udev", "usb") or s in ("udev", "systemd-udevd", "gvfsd-trash"):
        return CAT_DEVICE, "udev.event"

    # --- systemd services / sessions ---
    if _contains(u, ".service") or s == "systemd":
        if _rx(r"failed|error|status=|main process exited").search(message or ""):
            return CAT_SYSTEM, "service.fail"
        if _rx(r"started|start request|begin.*start").search(message or ""):
            return CAT_SYSTEM, "service.start"
        if _rx(r"stopped|stop-sigterm|deactivat").search(message or ""):
            return CAT_SYSTEM, "service.stop"
        if _rx(r"^(new )?session|session [0-9() ]*(opened|started|logged|closed|removed)").search(message or ""):
            return CAT_SYSTEM, "system.session"
        return CAT_SYSTEM, "system.message"

    # --- fallbacks ---
    if _contains(s, "chronyd", "ntp", "timesyncd") or _rx(r"clock|time jump|synchron").search(message or ""):
        return CAT_SYSTEM, "system.time"
    if _contains(u, "session", "user@") or _rx(r"session-").search(u or ""):
        # A user-program syslog line (e.g. `logger` from the user's session).
        # Only genuine session-lifecycle text should be "session"; anything
        # else is a generic system/application message.
        if _rx(r"^(new )?session|session [0-9() ]*(opened|started|logged|closed|removed)").search(message or ""):
            return CAT_SYSTEM, "system.session"
        return CAT_SYSTEM, "system.message"
    return CAT_UNKNOWN, "unknown"


def level_for(prio: Any, category: str = "", event_type: str = "", message: str = "") -> str:
    """Severity string for a Linux entry.

    Starts from the syslog priority map, then applies semantic overrides so an
    entry is never demoted below what its meaning implies (mirrors the Windows
    rule: severity comes from event semantics, not just the level field).
    """
    try:
        p = int(prio)
    except (TypeError, ValueError):
        p = 6
    level = PRIORITY_TO_LEVEL.get(p, "info")

    if category in (CAT_AUTH, CAT_SSH) and "fail" in event_type:
        return "error"
    if category == CAT_PRIVILEGE and event_type == "sudo.fail":
        return "error"
    if category == CAT_KERNEL and event_type == "kernel.oom":
        return "critical"
    if category == CAT_SYSTEM and event_type == "service.fail":
        return "error"
    if event_type in ("ssh.auth_fail", "auth.fail"):
        return "error"
    # semantic demotion: a snoopy process.exec at priority 5 is still "info"
    if event_type == "process.exec":
        return "info"
    return level


def normalize(
    source_computer: str,
    unit: str = "",
    syslog_id: str = "",
    comm: str = "",
    message: str = "",
    prio: Any = 6,
    extra: Optional[dict] = None,
) -> dict:
    """Produce the normalized Linux event envelope (flat fields + fields)."""
    category, event_type = classify(unit=unit, syslog_id=syslog_id, comm=comm,
                                    message=message, prio=prio)
    level = level_for(prio, category, event_type, message)
    event_id = EVENT_TYPE_CODES.get(event_type, EVENT_TYPE_CODES["unknown"])
    fields: dict[str, Any] = {
        "unit": unit or "",
        "syslog_identifier": syslog_id or "",
        "comm": comm or "",
        "priority": str(prio),
        "category": category,
        "event_type": event_type,
        "source_type": "linux_journald",
    }
    if extra:
        fields.update({k: v for k, v in extra.items() if v is not None})
    return {
        "category": category,
        "event_type": event_type,
        "event_id": event_id,
        "level": level,
        "fields": fields,
        "parsed": {
            "source_type": "linux_journald",
            "os": "linux",
            "unit": fields.get("unit", ""),
            "syslog_identifier": fields.get("syslog_identifier", ""),
            "comm": fields.get("comm", ""),
            "exe": fields.get("exe", ""),
            "uid": fields.get("uid", ""),
            "gid": fields.get("gid", ""),
            "cwd": fields.get("cwd", ""),
            "priority": fields.get("priority", ""),
            "category": category,
            "event_type": event_type,
        },
    }
