"""Tests for benign baseline rules (schema, matching, API, ingest tagging).

Run in the application image:

    docker run --rm \
      -v "$PWD/backend:/app" \
      --entrypoint python3 \
      windows-event-collector-eventhorizon -m unittest discover -s /app/tests -v
"""
import asyncio
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import aiosqlite
from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.benign import (
    RuleValidationError,
    compile_rule,
    effective_mode,
    evaluate_event,
    load_rules,
    parse_utc,
    suggest_match,
    validate_match,
)
from app.config import settings
from app.database import apply_benign_migrations, init_db
from app.main import app

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
# Discord.exe under any version folder of any user's profile: "*" stays in
# one path segment, "**" crosses segments.
DISCORD_GLOB = "C:\\Users\\*\\AppData\\Local\\Discord\\**\\Discord.exe"


def discord_event(computer="TEST-PC", destination="discord.com", level="info"):
    message = (
        "File creation time changed:\r\n"
        "Image: C:\\Users\\test\\AppData\\Local\\Discord\\app-1.0.9269\\Discord.exe\r\n"
        "TargetFilename: C:\\Users\\test\\AppData\\Roaming\\discord\\Network\\X.tmp"
    )
    if destination:
        message += f"\r\nDestinationHostname: {destination}"
    return {
        "source_computer": computer,
        "computer_name": computer,
        "channel": SYSMON_CHANNEL,
        "event_id": 2,
        "level": level,
        "message": message,
        "raw_json": json.dumps({
            "System": {"EventID": 2, "Channel": SYSMON_CHANNEL},
            "EventData": {
                "Image": (
                    "C:\\Users\\test\\AppData\\Local\\Discord\\app-1.0.9269\\"
                    "Discord.exe"
                ),
                "TargetFilename": "C:\\Users\\test\\AppData\\Roaming\\x.tmp",
            },
        }),
    }


def discord_dns_event(computer="TEST-PC", destination="discord.com", level="info"):
    """A Sysmon DNS query as a message-only forwarder sends it (no EventData)."""
    return {
        "source_computer": computer,
        "computer_name": computer,
        "channel": SYSMON_CHANNEL,
        "event_id": 22,
        "level": level,
        "message": (
            "Dns query:\r\n"
            "RuleName: -\r\n"
            "ProcessId: 4242\r\n"
            f"QueryName: {destination}\r\n"
            "QueryStatus: 0\r\n"
            "Image: C:\\Users\\test\\AppData\\Local\\Discord\\app-1.0.9269\\Discord.exe"
        ),
    }


def make_rule(rule_id, match, scope="computer", computer="TEST-PC"):
    return compile_rule({
        "id": rule_id,
        "scope": scope,
        "computer": computer,
        "match_json": match,
    })


class BenignValidationTest(unittest.TestCase):
    def test_image_path_requires_separator(self):
        with self.assertRaises(RuleValidationError):
            validate_match({"image_path": "Discord.exe"})

    def test_image_path_last_segment_must_name_something(self):
        with self.assertRaises(RuleValidationError):
            validate_match({"image_path": "C:\\Users\\*"})

    def test_destination_must_not_be_only_wildcards(self):
        with self.assertRaises(RuleValidationError):
            validate_match({"destination": "*"})

    def test_rule_needs_a_strong_identity_field(self):
        with self.assertRaises(RuleValidationError):
            validate_match({"channel": "Security"})
        with self.assertRaises(RuleValidationError):
            validate_match({"event_id": 4688})
        with self.assertRaises(RuleValidationError):
            validate_match({})

    def test_channel_plus_event_id_is_allowed(self):
        cleaned = validate_match({"channel": "Security", "event_id": "4688"})
        self.assertEqual(cleaned["channel"], "Security")
        self.assertEqual(cleaned["event_id"], 4688)

    def test_destination_only_is_allowed(self):
        cleaned = validate_match({"destination": "*.discord.com"})
        self.assertEqual(cleaned["destination"], "*.discord.com")

    def test_unknown_fields_rejected(self):
        with self.assertRaises(RuleValidationError):
            validate_match({"imag_path": "C:\\x\\Discord.exe"})

    def test_event_id_bounds(self):
        # Windows EventIDs are 0..65535.  Linux events carry synthetic codes
        # (>= 1,000,000), so rules must accept the signed 32-bit range that the
        # SQLite INTEGER column can hold.
        for value in (0, 1, 65535, 1000301, 2_147_483_647):
            with self.subTest(value=value):
                cleaned = validate_match({"channel": "Security", "event_id": value})
                self.assertEqual(cleaned["event_id"], value)
                self.assertIs(type(cleaned["event_id"]), int)

        for value in (-1, 2_147_483_648):
            with self.subTest(value=value):
                with self.assertRaises(RuleValidationError) as ctx:
                    validate_match({"channel": "Security", "event_id": value})
                self.assertIn(
                    "event_id must be an integer between 0 and 2147483647",
                    str(ctx.exception),
                )

        for value in ("abc", "1.5"):
            with self.subTest(value=value):
                with self.assertRaises(RuleValidationError) as ctx:
                    validate_match({"channel": "Security", "event_id": value})
                self.assertIn("event_id must be an integer", str(ctx.exception))

        for value in (True, 1.5):
            with self.subTest(value=value):
                with self.assertRaises(RuleValidationError):
                    validate_match({"channel": "Security", "event_id": value})

    def test_whitespace_in_identity_fields_rejected(self):
        with self.assertRaises(RuleValidationError):
            validate_match({"destination": "discord .com"})
        with self.assertRaises(RuleValidationError):
            validate_match({"destination": "*.discord.com", "computer": "TEST PC"})

    def test_channel_names_keep_their_single_spaces(self):
        # Real channel names contain spaces, and the modal pre-fills them.
        for channel in ("Windows PowerShell", "Microsoft-Windows-Windows Defender/Operational"):
            with self.subTest(channel=channel):
                cleaned = validate_match({"channel": channel, "event_id": 400})
                self.assertEqual(cleaned["channel"], channel)

    def test_pasted_whitespace_in_a_channel_is_refused(self):
        # A tab, a line break, another whitespace character or a run of
        # spaces comes from a paste; matching it would never fire.
        for channel in (
            "Windows" + chr(9) + "PowerShell",
            "Security" + chr(10) + "4688",
            "Windows" + chr(0xA0) + "PowerShell",
            "Windows  PowerShell",
        ):
            with self.subTest(channel=channel):
                with self.assertRaises(RuleValidationError):
                    validate_match({"channel": channel, "event_id": 400})


class BenignMatchingTest(unittest.TestCase):
    def test_exact_path_matches(self):
        event = discord_event()
        rule = make_rule(1, {
            "image_path": (
                "C:\\Users\\test\\AppData\\Local\\Discord\\app-1.0.9269\\"
                "Discord.exe"
            )
        })
        self.assertEqual(evaluate_event(event, "TEST-PC", [rule]), 1)

    def test_glob_path_matches_case_insensitively(self):
        event = discord_event()
        rule = make_rule(1, {"image_path": "**\\discord.exe"})
        self.assertEqual(evaluate_event(event, "TEST-PC", [rule]), 1)
        # Forward slashes are accepted and normalized too.
        rule = make_rule(1, {"image_path": "**/Discord.exe"})
        self.assertEqual(evaluate_event(event, "TEST-PC", [rule]), 1)

    def test_different_binary_does_not_match(self):
        event = discord_event()
        event["message"] = event["message"].replace("Discord.exe", "Teams.exe")
        event["raw_json"] = event["raw_json"].replace("Discord.exe", "Teams.exe")
        rule = make_rule(1, {"image_path": DISCORD_GLOB})
        self.assertIsNone(evaluate_event(event, "TEST-PC", [rule]))

    def test_destination_from_message(self):
        rule = make_rule(1, {"destination": "discord.com"})
        self.assertEqual(
            evaluate_event(discord_dns_event(destination="discord.com"), "TEST-PC", [rule]),
            1,
        )
        self.assertIsNone(
            evaluate_event(discord_dns_event(destination="example.com"), "TEST-PC", [rule])
        )
        # A file-time event has no destination, whatever its message says.
        self.assertIsNone(
            evaluate_event(discord_event(destination="discord.com"), "TEST-PC", [rule])
        )

    def test_destination_from_fields_and_ip(self):
        event = {
            "source_computer": "TEST-PC",
            "channel": "Security",
            "event_id": 5156,
            "fields": {"dst_ip": "203.0.113.9", "domain": "cdn.example.net"},
        }
        self.assertEqual(
            evaluate_event(event, "TEST-PC", [make_rule(1, {"destination": "203.0.113.9"})]),
            1,
        )
        # Only the primary destination (the IP) counts, not every
        # destination-like value of the event.
        self.assertIsNone(
            evaluate_event(event, "TEST-PC", [make_rule(2, {"destination": "*.example.net"})])
        )
        self.assertIsNone(
            evaluate_event(event, "TEST-PC", [make_rule(3, {"destination": "example.com"})])
        )

    def test_channel_and_event_id(self):
        rule = make_rule(1, {"channel": SYSMON_CHANNEL, "event_id": 2})
        self.assertEqual(evaluate_event(discord_event(), "TEST-PC", [rule]), 1)
        event = discord_event()
        event["event_id"] = 3
        self.assertIsNone(evaluate_event(event, "TEST-PC", [rule]))

    def test_scope_computer_filters_other_hosts(self):
        rule = make_rule(1, {"image_path": DISCORD_GLOB}, computer="OTHER-PC")
        self.assertIsNone(evaluate_event(discord_event(), "TEST-PC", [rule]))
        self.assertEqual(
            evaluate_event(discord_event(computer="OTHER-PC"), "OTHER-PC", [rule]), 1
        )

    def test_scope_all_with_computer_glob(self):
        rule = make_rule(
            1, {"image_path": DISCORD_GLOB, "computer": "test-*"},
            scope="all", computer=None,
        )
        self.assertEqual(evaluate_event(discord_event(), "TEST-PC", [rule]), 1)
        self.assertIsNone(
            evaluate_event(discord_event(computer="PROD-PC"), "PROD-PC", [rule])
        )

    def test_all_fields_are_logical_and(self):
        rule = make_rule(1, {
            "image_path": DISCORD_GLOB,
            "destination": "discord.com",
            "event_id": 22,
        })
        self.assertEqual(evaluate_event(discord_dns_event(), "TEST-PC", [rule]), 1)
        self.assertIsNone(
            evaluate_event(discord_dns_event(destination="example.com"), "TEST-PC", [rule])
        )

    def test_first_match_wins(self):
        rules = [
            make_rule(7, {"image_path": DISCORD_GLOB}),
            make_rule(9, {"channel": SYSMON_CHANNEL, "event_id": 2}),
        ]
        self.assertEqual(evaluate_event(discord_event(), "TEST-PC", rules), 7)

    def test_effective_modes(self):
        now = datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc)
        shadow = {
            "enabled": 1,
            "mode": "shadow",
            "shadow_until": "2026-12-17T15:00:00Z",
            "expires_at": None,
        }
        self.assertEqual(effective_mode(shadow, now), "shadow")
        promoted = dict(shadow, mode="tag")
        self.assertEqual(effective_mode(promoted, now), "active")
        # Once shadow_until passes the same row is effectively active.
        self.assertEqual(
            effective_mode(shadow, datetime(2027, 1, 1, tzinfo=timezone.utc)),
            "active",
        )
        expired = dict(shadow, expires_at="2026-01-01T00:00:00Z")
        self.assertEqual(effective_mode(expired, now), "expired")
        disabled = dict(shadow, enabled=0)
        self.assertEqual(effective_mode(disabled, now), "disabled")

    def test_suggest_match_preserves_display_values(self):
        suggestion = suggest_match(discord_event(computer="TEST-PC"))
        self.assertEqual(suggestion["channel"], SYSMON_CHANNEL)
        self.assertEqual(suggestion["event_id"], 2)
        self.assertEqual(suggestion["computer"], "TEST-PC")
        self.assertIn("Discord.exe", suggestion["image_path"])
        # A file-time event has no destination field to suggest.
        self.assertNotIn("destination", suggestion)
        dns = suggest_match(discord_dns_event(destination="discord.com"))
        self.assertEqual(dns["destination"], "discord.com")


class BenignSchemaTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        database.DB_PATH = self.path

    async def asyncTearDown(self):
        database.DB_PATH = None
        self.tmp.cleanup()

    async def _open(self):
        db = await aiosqlite.connect(self.path)
        db.row_factory = aiosqlite.Row
        return db

    async def test_init_db_twice_creates_columns_and_indexes(self):
        await init_db()
        await init_db()

        db = await self._open()
        try:
            rule_cols = {
                row["name"]
                for row in await (await db.execute("PRAGMA table_info(benign_rules)")).fetchall()
            }
            self.assertEqual(
                rule_cols,
                {
                    "id", "name", "note", "match_json", "scope", "computer",
                    "mode", "shadow_until", "expires_at", "enabled",
                    "created_at", "created_by", "match_count", "last_matched_at",
                    "version",
                },
            )
            for table in ("events", "findings"):
                cols = {
                    row["name"]
                    for row in await (await db.execute(f"PRAGMA table_info({table})")).fetchall()
                }
                self.assertIn("benign_rule_id", cols)
                indexes = {
                    row["name"]
                    for row in await (await db.execute(f"PRAGMA index_list({table})")).fetchall()
                }
                self.assertIn(f"idx_{table}_benign_rule_id", indexes)

            rule_indexes = {
                row["name"]
                for row in await (await db.execute("PRAGMA index_list(benign_rules)")).fetchall()
            }
            self.assertIn("idx_benign_rules_enabled", rule_indexes)
        finally:
            await db.close()

    async def test_legacy_rows_keep_null_tag_and_migration_is_repeatable(self):
        await init_db()
        conn = sqlite3.connect(self.path)
        conn.execute(
            "INSERT INTO events (source_computer, channel, event_id) VALUES ('PC', 'Security', 1)"
        )
        conn.execute(
            "INSERT INTO findings (event_id, finding_type, title) VALUES (1, 'security', 'legacy')"
        )
        conn.commit()
        conn.close()

        db = await self._open()
        try:
            await apply_benign_migrations(db)
            await apply_benign_migrations(db)
            event = await (await db.execute(
                "SELECT benign_rule_id FROM events WHERE id = 1"
            )).fetchone()
            finding = await (await db.execute(
                "SELECT benign_rule_id FROM findings WHERE id = 1"
            )).fetchone()
            self.assertIsNone(event["benign_rule_id"])
            self.assertIsNone(finding["benign_rule_id"])
        finally:
            await db.close()

    async def test_load_rules_skips_disabled_and_expired(self):
        await init_db()
        db = await self._open()
        try:
            rows = [
                ("active", "shadow", None, None, 1),
                ("disabled", "shadow", None, None, 0),
                ("expired", "tag", None, "2000-01-01T00:00:00Z", 1),
                ("future", "tag", None, "2999-01-01T00:00:00Z", 1),
            ]
            for name, mode, shadow, expires, enabled in rows:
                await db.execute(
                    """INSERT INTO benign_rules
                       (name, note, match_json, scope, computer, mode, shadow_until,
                        expires_at, enabled)
                       VALUES (?, 'test', ?, 'computer', 'TEST-PC', ?, ?, ?, ?)""",
                    (
                        name,
                        json.dumps({"image_path": DISCORD_GLOB}),
                        mode, shadow, expires, enabled,
                    ),
                )
            await db.commit()
            rules = await load_rules(db)
            self.assertEqual({rule.id for rule in rules}, {1, 4})
        finally:
            await db.close()


class BenignApiTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        database.DB_PATH = self.path
        self._old_auth_mode = settings.auth_mode
        settings.auth_mode = "none"
        auth_module.settings.auth_mode = "none"

        asyncio.run(init_db())
        conn = sqlite3.connect(self.path)
        conn.execute(
            """INSERT INTO events
               (source_computer, channel, event_id, level, message, raw_json, timestamp)
               VALUES ('TEST-PC', ?, 2, 'info', ?, ?, '2026-12-10 05:04:33')""",
            (
                SYSMON_CHANNEL,
                discord_event()["message"],
                discord_event()["raw_json"],
            ),
        )
        conn.commit()
        self.event_id = conn.execute("SELECT MAX(id) FROM events").fetchone()[0]
        conn.close()

        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        settings.auth_mode = self._old_auth_mode
        auth_module.settings.auth_mode = self._old_auth_mode
        database.DB_PATH = None
        self.tmp.cleanup()

    def _count(self, sql, params=()):
        conn = sqlite3.connect(self.path)
        try:
            return conn.execute(sql, params).fetchone()[0]
        finally:
            conn.close()

    def _create(self, **overrides):
        payload = {
            "name": "Discord timestomp baseline",
            "note": "Reviewed finding 26; Discord rewrites its cache timestamps.",
            "match": {
                "image_path": DISCORD_GLOB,
                "channel": SYSMON_CHANNEL,
                "event_id": 2,
            },
            "scope": "computer",
            "computer": "TEST-PC",
        }
        payload.update(overrides)
        return self.client.post("/api/v1/benign-rules", json=payload)

    def test_create_defaults_are_shadow_and_thirty_days(self):
        response = self._create()
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "shadow")
        self.assertEqual(body["effective_mode"], "shadow")
        self.assertTrue(body["enabled"])
        expires = parse_utc(body["expires_at"])
        shadow_until = parse_utc(body["shadow_until"])
        now = datetime.now(timezone.utc)
        self.assertAlmostEqual((expires - now).days, 30, delta=1)
        self.assertAlmostEqual((shadow_until - now).days, 7, delta=1)

    def test_create_zero_shadow_days_is_active(self):
        response = self._create(shadow_days=0)
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "tag")
        self.assertEqual(body["effective_mode"], "active")
        self.assertIsNone(body["shadow_until"])

    def test_create_never_expires(self):
        response = self._create(expires_in_days=None)
        self.assertEqual(response.status_code, 201, response.text)
        self.assertIsNone(response.json()["expires_at"])

    def test_create_rejects_bare_filename(self):
        response = self._create(match={"image_path": "Discord.exe"})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("path separator", response.json()["detail"])

    def test_create_rejects_rule_too_broad(self):
        response = self._create(match={"channel": SYSMON_CHANNEL})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("too broad", response.json()["detail"])

    def test_create_requires_note(self):
        response = self._create(note="  ")
        self.assertEqual(response.status_code, 400, response.text)

    def test_a_rule_from_a_channel_with_a_space_is_created_and_matches(self):
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO events (source_computer, channel, event_id, level, message)
               VALUES ('TEST-PC', 'Windows PowerShell', 400, 'info', 'Engine state is changed')"""
        )
        anchor_id = cursor.lastrowid
        conn.commit()
        conn.close()

        # What the modal does: pre-fill from the anchor, then create.
        suggestion = self.client.get(
            "/api/v1/benign-rules/suggest", params={"event_id": anchor_id}
        ).json()
        self.assertEqual(suggestion["match"]["channel"], "Windows PowerShell")
        response = self._create(
            match={"channel": suggestion["match"]["channel"],
                   "event_id": suggestion["match"]["event_id"]},
            tag_event_id=anchor_id,
        )
        self.assertEqual(response.status_code, 201, response.text)
        rule_id = response.json()["id"]

        response = self.client.post("/api/v1/events/ingest", json=[{
            "source_computer": "TEST-PC",
            "channel": "Windows PowerShell",
            "event_id": 400,
            "level": "info",
            "message": "Engine state is changed",
        }])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["benign_tagged"], 1)
        self.assertEqual(self._count(
            "SELECT COUNT(*) FROM events WHERE benign_rule_id = ?", (rule_id,)), 2)

    def test_list_reports_effective_mode_and_counts(self):
        self._create()
        response = self.client.get("/api/v1/benign-rules")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["items"][0]["effective_mode"], "shadow")
        self.assertEqual(body["items"][0]["match_count"], 0)

    def test_preview_counts_matching_events(self):
        response = self.client.post(
            "/api/v1/benign-rules/preview",
            json={
                "match": {"image_path": DISCORD_GLOB, "channel": SYSMON_CHANNEL},
                "scope": "computer",
                "computer": "TEST-PC",
                "lookback_days": 7,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["matched"], 1)
        self.assertEqual(len(body["samples"]), 1)
        self.assertEqual(body["samples"][0]["event_id"], 2)

        response = self.client.post(
            "/api/v1/benign-rules/preview",
            json={
                "match": {"destination": "example.com"},
                "scope": "all",
                "lookback_days": 7,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["matched"], 0)

    def test_synthetic_linux_event_id_preview_and_create(self):
        # Linux normalizer codes are >= 1,000,000 (EVENT_TYPE_CODES).
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO events
               (source_computer, channel, event_id, level, message)
               VALUES ('LINUX-PC', 'kernel', 1000301, 'info', 'overlayfs')"""
        )
        linux_event_id = cursor.lastrowid
        conn.commit()
        conn.close()

        response = self.client.post(
            "/api/v1/benign-rules/preview",
            json={
                "match": {"channel": "kernel", "event_id": 1000301},
                "scope": "computer",
                "computer": "LINUX-PC",
                "lookback_days": 7,
            },
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["matched"], 1)
        self.assertEqual(body["samples"][0]["event_id"], 1000301)
        self.assertIs(type(body["match"]["event_id"]), int)

        response = self._create(
            name="Linux kernel overlayfs baseline",
            match={"channel": "kernel", "event_id": 1000301},
            scope="all",
            computer=None,
            tag_event_id=linux_event_id,
        )
        self.assertEqual(response.status_code, 201, response.text)
        rule = response.json()
        self.assertEqual(rule["match"]["event_id"], 1000301)
        self.assertIs(type(rule["match"]["event_id"]), int)
        self.assertEqual(rule["tagged"]["event_ids"], [linux_event_id])

        listed = self.client.get("/api/v1/benign-rules").json()["items"][0]
        self.assertEqual(listed["match"]["event_id"], 1000301)
        self.assertIs(type(listed["match"]["event_id"]), int)

    def test_suggest_returns_anchor_fields(self):
        response = self.client.get(
            "/api/v1/benign-rules/suggest", params={"event_id": self.event_id}
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["computer"], "TEST-PC")
        self.assertEqual(body["match"]["channel"], SYSMON_CHANNEL)
        self.assertEqual(body["match"]["event_id"], 2)
        self.assertIn("Discord.exe", body["match"]["image_path"])

    def test_promote_and_disable(self):
        rule_id = self._create().json()["id"]

        response = self.client.patch(
            f"/api/v1/benign-rules/{rule_id}", json={"mode": "tag"}
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["mode"], "tag")
        self.assertEqual(body["effective_mode"], "active")
        self.assertIsNone(body["shadow_until"])

        response = self.client.patch(
            f"/api/v1/benign-rules/{rule_id}", json={"enabled": False}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["effective_mode"], "disabled")

    def test_patch_expiry_never(self):
        rule_id = self._create().json()["id"]
        response = self.client.patch(
            f"/api/v1/benign-rules/{rule_id}", json={"expires_in_days": None}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIsNone(response.json()["expires_at"])

        response = self.client.patch(
            f"/api/v1/benign-rules/{rule_id}", json={"expires_in_days": 12}
        )
        self.assertEqual(response.status_code, 400, response.text)

    def test_create_scope_all_from_anchor_drops_anchor_computer(self):
        response = self._create(
            scope="all",
            computer=None,
            match={
                "image_path": DISCORD_GLOB,
                "channel": SYSMON_CHANNEL,
                "event_id": 2,
                # This is what the modal used to seed from the anchor host.
                "computer": "TEST-PC",
            },
            tag_event_id=self.event_id,
        )
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        self.assertEqual(body["scope"], "all")
        self.assertNotIn("computer", body["match"])
        self.assertEqual(body["tagged"]["event_ids"], [self.event_id])

        listed = self.client.get("/api/v1/benign-rules").json()["items"][0]
        self.assertNotIn("computer", listed["match"])

    def test_create_scope_all_from_finding_anchor_drops_anchor_computer(self):
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO findings
               (event_id, finding_type, severity, title, status)
               VALUES (?, 'security', 'warning', 'anchor', 'open')""",
            (self.event_id,),
        )
        finding_id = cursor.lastrowid
        conn.commit()
        conn.close()

        response = self._create(
            scope="all",
            computer=None,
            match={"image_path": DISCORD_GLOB, "computer": "TEST-PC"},
            tag_finding_id=finding_id,
        )
        self.assertEqual(response.status_code, 201, response.text)
        self.assertNotIn("computer", response.json()["match"])

    def test_create_scope_all_keeps_explicit_computer_pattern(self):
        response = self._create(
            scope="all",
            computer=None,
            computer_match_explicit=True,
            match={"image_path": DISCORD_GLOB, "computer": "TEST-PC"},
        )
        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(response.json()["match"]["computer"], "TEST-PC")

    def test_patch_match_is_revalidated_and_saved(self):
        rule_id = self._create().json()["id"]
        widened = {
            "image_path": (
                "C:\\Users\\test\\AppData\\Local\\Discord\\app-*\\Discord.exe"
            ),
            "channel": SYSMON_CHANNEL,
            "event_id": 2,
        }
        response = self.client.patch(
            f"/api/v1/benign-rules/{rule_id}", json={"match": widened}
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["match"], widened)
        self.assertEqual(response.json()["effective_mode"], "shadow")

        listed = self.client.get("/api/v1/benign-rules").json()["items"][0]
        self.assertEqual(listed["match"], widened)

        response = self.client.patch(
            f"/api/v1/benign-rules/{rule_id}",
            json={"match": {"image_path": "Discord.exe"}},
        )
        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("path separator", response.json()["detail"])

        response = self.client.patch(
            f"/api/v1/benign-rules/{rule_id}",
            json={"match": {"channel": SYSMON_CHANNEL}},
        )
        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("too broad", response.json()["detail"])

        # A rejected update must not have replaced the stored match.
        listed = self.client.get("/api/v1/benign-rules").json()["items"][0]
        self.assertEqual(listed["match"], widened)

    def test_delete_keeps_historical_tags(self):
        response = self._create(tag_event_id=self.event_id)
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        rule_id = body["id"]
        self.assertEqual(body["tagged"]["event_ids"], [self.event_id])
        self.assertEqual(
            self._count(
                "SELECT benign_rule_id FROM events WHERE id = ?", (self.event_id,)
            ),
            rule_id,
        )

        response = self.client.delete(f"/api/v1/benign-rules/{rule_id}")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["historical_tags_kept"])
        self.assertEqual(self._count("SELECT COUNT(*) FROM benign_rules"), 0)
        # The event survives, tag included; serialization reports revoked.
        self.assertEqual(
            self._count(
                "SELECT benign_rule_id FROM events WHERE id = ?", (self.event_id,)
            ),
            rule_id,
        )
        event = self.client.get(f"/api/v1/events/{self.event_id}").json()
        self.assertEqual(event["benign_rule_id"], rule_id)
        self.assertEqual(event["benign"]["effective_mode"], "revoked")

    def test_ingest_tags_only_the_matching_event(self):
        rule_id = self._create(
            computer="INGEST-PC",
            match={
                "image_path": DISCORD_GLOB,
                "channel": SYSMON_CHANNEL,
                "event_id": 22,
                "destination": "discord.com",
            },
        ).json()["id"]

        matching = discord_dns_event(
            computer="INGEST-PC", destination="discord.com", level="warning"
        )
        nonmatching_same_binary = discord_dns_event(
            computer="INGEST-PC", destination="example.com", level="warning"
        )
        response = self.client.post(
            "/api/v1/events/ingest",
            json=[matching, nonmatching_same_binary],
        )
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["inserted"], 2, body)
        self.assertEqual(body["benign_tagged"], 1, body)

        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """SELECT id, message, benign_rule_id FROM events
               WHERE source_computer = 'INGEST-PC' ORDER BY id"""
        ).fetchall()
        conn.close()
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["benign_rule_id"], rule_id)
        self.assertIn("discord.com", rows[0]["message"])
        self.assertIsNone(rows[1]["benign_rule_id"])
        self.assertIn("example.com", rows[1]["message"])

        rule = self.client.get("/api/v1/benign-rules").json()["items"][0]
        self.assertEqual(rule["match_count"], 1)
        self.assertIsNotNone(rule["last_matched_at"])
        self.assertEqual(rule["tagged_events"], 1)

    def test_ingest_does_not_tag_different_binary(self):
        self._create(
            computer="INGEST-PC",
            match={"image_path": DISCORD_GLOB},
        )
        event = discord_event(computer="INGEST-PC", level="warning")
        event["message"] = event["message"].replace("Discord.exe", "Teams.exe")
        event["raw_json"] = event["raw_json"].replace("Discord.exe", "Teams.exe")
        response = self.client.post("/api/v1/events/ingest", json=[event])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["benign_tagged"], 0)

    def test_finding_inherits_and_shadow_becomes_active(self):
        rule_id = self._create(tag_event_id=self.event_id).json()["id"]

        response = self.client.post(
            "/api/v1/findings",
            json={
                "event_id": self.event_id,
                "finding_type": "security",
                "severity": "warning",
                "title": "Discord timestomp",
            },
        )
        self.assertEqual(response.status_code, 201, response.text)
        finding_id = response.json()["id"]

        finding = self.client.get(f"/api/v1/findings/{finding_id}").json()
        self.assertEqual(finding["benign_rule_id"], rule_id)
        self.assertEqual(finding["benign"]["effective_mode"], "shadow")
        self.assertEqual(finding["severity"], "warning")

        # Simulate shadow_until passing: the label becomes an active BENIGN
        # tag, while the finding severity/status are untouched.
        conn = sqlite3.connect(self.path)
        conn.execute(
            "UPDATE benign_rules SET shadow_until = '2000-01-01T00:00:00Z' WHERE id = ?",
            (rule_id,),
        )
        conn.commit()
        conn.close()

        finding = self.client.get(f"/api/v1/findings/{finding_id}").json()
        self.assertEqual(finding["benign"]["effective_mode"], "active")
        self.assertEqual(finding["severity"], "warning")
        self.assertEqual(finding["status"], "open")

    def test_marking_from_finding_tags_existing_row(self):
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO findings
               (event_id, finding_type, severity, title, status)
               VALUES (?, 'security', 'warning', 'existing', 'open')""",
            (self.event_id,),
        )
        finding_id = cursor.lastrowid
        conn.commit()
        conn.close()

        response = self._create(
            tag_finding_id=finding_id, tag_event_id=self.event_id
        )
        self.assertEqual(response.status_code, 201, response.text)
        rule_id = response.json()["id"]
        # The finding is reachable through both the anchor event and the
        # explicit finding id; it must be counted once, not twice.
        self.assertEqual(response.json()["tagged"]["findings"], 1)

        finding = self.client.get(f"/api/v1/findings/{finding_id}").json()
        self.assertEqual(finding["benign_rule_id"], rule_id)
        event = self.client.get(f"/api/v1/events/{self.event_id}").json()
        self.assertEqual(event["benign_rule_id"], rule_id)

    def _insert_finding(self, finding_type):
        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO findings (event_id, finding_type, severity, title, status)
               VALUES (?, ?, 'high', 'existing', 'open')""",
            (self.event_id, finding_type),
        )
        conn.commit()
        conn.close()
        return cursor.lastrowid

    def _finding_tag(self, finding_id):
        return self._count("SELECT benign_rule_id FROM findings WHERE id = ?", (finding_id,))

    def test_creating_a_rule_never_tags_an_ioc_finding_of_the_anchor_event(self):
        ioc_id = self._insert_finding("ioc")
        security_id = self._insert_finding("security")

        response = self._create(tag_event_id=self.event_id)
        self.assertEqual(response.status_code, 201, response.text)
        rule_id = response.json()["id"]
        self.assertEqual(response.json()["tagged"]["findings"], 1)
        self.assertEqual(self._finding_tag(security_id), rule_id)
        self.assertIsNone(self._finding_tag(ioc_id))

    def test_an_ioc_finding_as_the_anchor_is_not_tagged(self):
        ioc_id = self._insert_finding("ioc")

        response = self._create(tag_finding_id=ioc_id)
        self.assertEqual(response.status_code, 201, response.text)
        rule_id = response.json()["id"]
        self.assertEqual(response.json()["tagged"], {"event_ids": [self.event_id], "findings": 0})
        self.assertIsNone(self._finding_tag(ioc_id))
        # The rule still covers the reviewed event.
        self.assertEqual(self._count(
            "SELECT benign_rule_id FROM events WHERE id = ?", (self.event_id,)), rule_id)

    def test_an_ioc_finding_created_later_does_not_inherit_the_tag(self):
        rule_id = self._create(tag_event_id=self.event_id).json()["id"]
        for finding_type, expected in (("ioc", None), ("security", rule_id)):
            response = self.client.post("/api/v1/findings", json={
                "event_id": self.event_id,
                "finding_type": finding_type,
                "severity": "high",
                "title": "created after the rule",
            })
            self.assertEqual(response.status_code, 201, response.text)
            self.assertEqual(self._finding_tag(response.json()["id"]), expected, finding_type)

    def test_event_filter_yes_no_only(self):
        rule_id = self._create(tag_event_id=self.event_id).json()["id"]
        conn = sqlite3.connect(self.path)
        conn.execute(
            """INSERT INTO events (source_computer, channel, event_id, level, message)
               VALUES ('OTHER-PC', 'Security', 4688, 'info', 'not tagged')"""
        )
        conn.commit()
        conn.close()

        response = self.client.get("/api/v1/events", params={"benign": "yes"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["total"], 2)

        response = self.client.get("/api/v1/events", params={"benign": "only"})
        body = response.json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["items"][0]["benign_rule_id"], rule_id)

        response = self.client.get("/api/v1/events", params={"benign": "no"})
        body = response.json()
        self.assertEqual(body["total"], 1)
        self.assertIsNone(body["items"][0]["benign_rule_id"])

        response = self.client.get("/api/v1/events", params={"benign": "bogus"})
        self.assertEqual(response.status_code, 400, response.text)


class BenignFindingInheritanceTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "events.db")
        database.DB_PATH = self.path
        await init_db()

    async def asyncTearDown(self):
        database.DB_PATH = None
        self.tmp.cleanup()

    async def test_ioc_finding_never_inherits_a_benign_tag(self):
        from app.ioc import load_active_iocs, match_event, record_hits

        conn = sqlite3.connect(self.path)
        cursor = conn.execute(
            """INSERT INTO events
               (source_computer, channel, event_id, level, message, benign_rule_id)
               VALUES ('TEST-PC', 'Security', 5156, 'warning',
                       'connection to evil.example observed', 99)"""
        )
        event_id = cursor.lastrowid
        conn.execute(
            """INSERT INTO iocs (value, type, severity, active)
               VALUES ('evil.example', 'domain', 'high', 1)"""
        )
        conn.commit()
        conn.close()

        db = await aiosqlite.connect(self.path)
        db.row_factory = aiosqlite.Row
        try:
            # The same three steps both ingest paths take.
            hits = match_event({
                "id": event_id,
                "source_computer": "TEST-PC",
                "message": "connection to evil.example observed",
            }, await load_active_iocs(db))
            finding_ids = await record_hits(db, hits, event_id, "TEST-PC",
                                            "2026-12-10T00:00:00Z")
            self.assertEqual(len(finding_ids), 1)
            row = await (await db.execute(
                "SELECT benign_rule_id FROM findings WHERE id = ?",
                (finding_ids[0],),
            )).fetchone()
            self.assertIsNone(row["benign_rule_id"])
        finally:
            await db.close()


if __name__ == "__main__":
    unittest.main()
