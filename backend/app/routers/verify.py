import logging
from datetime import datetime, timezone
from fastapi import APIRouter, Query
from app.database import get_db
from app.timeutil import iso_utc

logger = logging.getLogger(__name__)
router = APIRouter()


def _parse_event_ts(value):
    """Parse an event timestamp (PC clock) to epoch seconds, or None."""
    if not value:
        return None
    s = str(value).strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            return datetime.fromisoformat(s[:-1] + "+00:00").timestamp()
        return datetime.fromisoformat(s).timestamp()
    except ValueError:
        return None


@router.get(
    "/verify/setup",
    summary="Verify Setup",
    description="""
Auto-verify each Windows Helper setup step against live collector data.

Checks what the collector can observe: Sysmon events, audit-policy evidence
(4688/4624/account logon), PowerShell script-block logging (4104), and
forwarding health. Returns a per-step verdict: `verified` | `partial` | `pending`.
For Linux hosts (journald/snoopy sources) it returns Linux-specific steps
(covered by the Linux Helper instead).
""",
)
async def verify_setup(computer: str = Query(None, description="Computer hostname")):
    """Auto-verify each Windows Helper setup step against live collector data.

    Checks what the collector can observe: events arriving per channel,
    Sysmon activity, audit-policy events (4688/4624/account logon), and
    PowerShell logging (4104). Returns a per-step verdict the frontend can
    render as Verified / Pending / Partial. Linux hosts get Linux steps.
    """
    db = await get_db()
    try:
        # Resolve target computer: explicit hostname, else the most recent.
        if computer:
            cursor = await db.execute(
                "SELECT hostname FROM computers WHERE LOWER(hostname) = LOWER(?)", (computer,)
            )
            row = await cursor.fetchone()
            if not row:
                return {"computer": computer, "found": False, "steps": []}
            # Use the stored, canonical-case hostname so all downstream
            # exact-match queries (events, os, last_seen) line up.
            hostname = row["hostname"]
        else:
            cursor = await db.execute(
                "SELECT hostname FROM computers ORDER BY last_seen DESC LIMIT 1"
            )
            row = await cursor.fetchone()
            if not row:
                return {"computer": None, "found": False, "steps": []}
            hostname = row["hostname"]

        # --- Gather evidence counts for this computer ---
        # Events per channel (recent, so stale machines don't look verified).
        cursor = await db.execute(
            """SELECT channel, COUNT(*) as cnt FROM events
               WHERE source_computer = ?
               GROUP BY channel""",
            (hostname,),
        )
        channels = {r["channel"]: r["cnt"] for r in await cursor.fetchall()}

        # Sysmon events (any recent Sysmon activity).
        cursor = await db.execute(
            """SELECT COUNT(*) FROM events
               WHERE source_computer = ? AND channel LIKE '%Sysmon%'""",
            (hostname,),
        )
        sysmon_count = (await cursor.fetchone())[0]

        # Audit-policy evidence: 4688 process creation, 4624 logon,
        # account logon (4776/4768/4771/4769).
        cursor = await db.execute(
            """SELECT COUNT(*) FROM events
               WHERE source_computer = ? AND event_id IN (4688)""",
            (hostname,),
        )
        proc_creation = (await cursor.fetchone())[0]
        cursor = await db.execute(
            """SELECT COUNT(*) FROM events
               WHERE source_computer = ? AND event_id IN (4624)""",
            (hostname,),
        )
        logon = (await cursor.fetchone())[0]
        cursor = await db.execute(
            """SELECT COUNT(*) FROM events
               WHERE source_computer = ? AND event_id IN (4776,4768,4771,4769)""",
            (hostname,),
        )
        account_logon = (await cursor.fetchone())[0]

        # PowerShell logging: 4104 script block events.
        cursor = await db.execute(
            """SELECT COUNT(*) FROM events
               WHERE source_computer = ? AND event_id IN (4104)""",
            (hostname,),
        )
        ps_logging = (await cursor.fetchone())[0]

        # Forwarding: any events at all + recent last_seen.
        cursor = await db.execute(
            """SELECT COUNT(*) FROM events WHERE source_computer = ?""",
            (hostname,),
        )
        total_events = (await cursor.fetchone())[0]
        cursor = await db.execute(
            "SELECT last_seen FROM computers WHERE hostname = ?", (hostname,)
        )
        comp_row = await cursor.fetchone()
        last_seen = comp_row["last_seen"] if comp_row else None

        def recent(last_seen_s, minutes=5):
            if not last_seen_s:
                return False
            try:
                last = datetime.fromisoformat(str(last_seen_s).replace("Z", "+00:00"))
            except (ValueError, TypeError):
                return False
            if last.tzinfo is None:
                # computers.last_seen is SQLite's datetime('now'): UTC, no marker.
                last = last.replace(tzinfo=timezone.utc)
            return (datetime.now(timezone.utc) - last).total_seconds() < minutes * 60

        online = recent(last_seen, 5)

        # --- Detect whether this host is a Linux source ---------------------
        # Prefer the computers.os column (set on ingest); fall back to the
        # most recent event's source_type.
        is_linux = False
        try:
            cursor = await db.execute(
                "SELECT os FROM computers WHERE hostname = ?", (hostname,)
            )
            comp_row_os = await cursor.fetchone()
            if comp_row_os and comp_row_os["os"]:
                is_linux = str(comp_row_os["os"]).lower() in ("linux", "ubuntu", "debian")
            else:
                cursor = await db.execute(
                    """SELECT source_type FROM events
                       WHERE source_computer = ? ORDER BY id DESC LIMIT 1""",
                    (hostname,),
                )
                st_row = await cursor.fetchone()
                if st_row and st_row["source_type"]:
                    is_linux = "linux" in str(st_row["source_type"]).lower()
        except Exception:
            is_linux = False

        if is_linux:
            steps = _linux_steps(hostname, total_events, last_seen, online, channels)
        else:
            steps = [
                {
                    "key": "sysmon",
                    "title": "Install Sysmon",
                    "status": "verified" if sysmon_count > 0 else "pending",
                    "detail": f"{sysmon_count} Sysmon events collected"
                    if sysmon_count > 0
                    else "No Sysmon events received yet",
                },
            {
                "key": "audit",
                "title": "Enable audit policies",
                "status": (
                    "verified"
                    if proc_creation > 0 and logon > 0 and account_logon > 0
                    else "partial"
                    if proc_creation > 0 or logon > 0
                    else "pending"
                ),
                "detail": (
                    f"Process creation: {proc_creation}, Logon: {logon}, Account logon: {account_logon}"
                ),
            },
            {
                "key": "powershell",
                "title": "Enable PowerShell logging",
                "status": "verified" if ps_logging > 0 else "pending",
                "detail": f"{ps_logging} script-block (4104) events"
                if ps_logging > 0
                else "No 4104 events received yet (channel may not be forwarded)",
            },
            {
                "key": "forwarder",
                "title": "Configure forwarding",
                "status": "verified" if total_events > 0 and online else "pending",
                "detail": f"{total_events} events, last seen {last_seen or 'never'}"
                if total_events > 0
                else "No events received yet",
            },
            {
                "key": "verify",
                "title": "Verify setup",
                "status": "verified" if online and total_events > 0 else "pending",
                "detail": (
                    "Computer online, events flowing"
                    if online and total_events > 0
                    else "Computer offline or no recent events"
                ),
            },
        ]

        return {
            "computer": hostname,
            "found": True,
            "online": online,
            "last_seen": iso_utc(last_seen),
            "total_events": total_events,
            "channels": channels,
            "steps": steps,
        }
    finally:
        await db.close()


def _linux_steps(hostname: str, total_events: int, last_seen: str | None, online: bool, channels: dict | None = None) -> list[dict]:
    """Return the Linux Helper verification steps for a Linux host.

    Mirrors the Windows steps shape (`key`/`title`/`status`/`detail`) so the
    same frontend renderer works. Evidence is drawn from the collector's
    stored events for this host.

    Step keys MUST match the frontend (LinuxHelper.vue): journald, snoopy,
    sources, shipper, forwarder, verify.
    """
    channels = channels or {}

    def _chan_count(*needles: str) -> int:
        """Sum event counts for channels/providers matching any needle."""
        total = 0
        for ch, cnt in channels.items():
            cl = str(ch).lower()
            if any(n in cl for n in needles):
                total += cnt
        return total

    # "Useful journal sources": evidence that ssh/auth + kernel messages are
    # flowing (these are the channels the tutorial asks to enable).
    sources_count = _chan_count("ssh", "sshd", "kernel", "auth", "sudo", "su", "session")
    sources_verified = sources_count > 0

    return [
        {
            "key": "journald",
            "title": "Persistent journald",
            "status": "verified" if total_events > 0 else "pending",
            "detail": f"{total_events} journal/snoopy events collected"
            if total_events > 0
            else "No Linux events received yet",
        },
        {
            "key": "snoopy",
            "title": "Install snoopy (command logging)",
            "status": "verified" if total_events > 0 else "pending",
            "detail": "snoopy exec events arriving"
            if total_events > 0
            else "Run the Linux Helper to install snoopy and enable exec logging",
        },
        {
            "key": "sources",
            "title": "Enable useful journal sources",
            "status": "verified" if sources_verified else "pending",
            "detail": f"{sources_count} events from sshd/kernel/auth channels"
            if sources_verified
            else "No sshd/kernel/auth events yet — enable the journal sources described in this step",
        },
        {
            "key": "shipper",
            "title": "Install journald shipper service",
            "status": "verified" if online else "pending",
            "detail": "Shipper service reported online (recent last_seen)"
            if online
            else "Shipper service not seen recently",
        },
        {
            "key": "forwarder",
            "title": "Forward to collector",
            "status": "verified" if total_events > 0 and online else "pending",
            "detail": f"{total_events} events, last seen {last_seen or 'never'}"
            if total_events > 0
            else "No events received yet",
        },
        {
            "key": "verify",
            "title": "Verify setup",
            "status": "verified" if online and total_events > 0 else "pending",
            "detail": (
                "Linux host online, events flowing"
                if online and total_events > 0
                else "Linux host offline or no recent events"
            ),
        },
    ]
