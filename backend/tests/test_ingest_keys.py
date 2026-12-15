"""Per-machine ingest keys: accept list, admin CRUD, auth and machine tracking.

Keys are minted through POST /api/v1/config/ingest-keys and embedded by the
Linux helper when it is called with ?key_id=<id> for an authenticated caller.
Ingest accepts any accepted key or the shared WELC_INGEST_TOKEN; if neither
exists, ingest stays open.
"""
import asyncio
import re
import unittest

from app.config import settings
from app.database import init_db
from tests.api_case import (
    ADMIN_TOKEN, ApiCase, bearer, event, ndjson, winlogbeat_doc,
)

KEYS = "/api/v1/config/ingest-keys"
INGEST = "/api/v1/events/ingest"
BULK_PATHS = ("/api/v1/events/_bulk", "/_bulk")
LINUX = "/api/v1/helper/linux"
LINUX_ALIAS = "/api/v1/config/linux-helper"
SHARED = "shared-ingest-token-0123456789"
PROBE = "0123abcd-0000-4000-8000-0123456789ab"
KEY_RE = re.compile(r"^ehk_[A-Za-z0-9_-]{43}$")


class IngestKeySchemaTest(ApiCase):
    def test_table_and_migration_are_idempotent(self):
        columns = {row["name"] for row in self.rows("PRAGMA table_info(ingest_keys)")}
        self.assertEqual(
            columns, {"id", "token", "computer", "created_at", "last_used_at"}
        )
        asyncio.run(init_db())
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM ingest_keys"), 0)


class IngestKeyAdminTest(ApiCase):
    def create_key(self):
        response = self.client.post(KEYS, json={})
        self.assertEqual(response.status_code, 201, response.text)
        body = response.json()
        self.assertEqual(
            set(body),
            {"status", "id", "key", "computer", "created_at", "last_used_at"},
        )
        self.assertEqual(body["status"], "ok")
        self.assertRegex(body["key"], KEY_RE)
        self.assertIsNone(body["computer"])
        self.assertIsNone(body["last_used_at"])
        self.assertIsInstance(body["created_at"], str)
        return body

    def key_row(self, key_id, headers=None):
        response = self.client.get(KEYS, headers=headers or {})
        self.assertEqual(response.status_code, 200, response.text)
        for item in response.json()["items"]:
            if item["id"] == key_id:
                return item
        return None

    def test_list_create_and_delete(self):
        response = self.client.get(KEYS)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            response.json(), {"items": [], "total": 0, "env_token_set": False}
        )
        self.assertEqual(response.headers["cache-control"], "no-store")

        created = self.create_key()
        response = self.client.get(KEYS)
        body = response.json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["items"], [{
            "id": created["id"],
            "key": created["key"],
            "computer": None,
            "created_at": created["created_at"],
            "last_used_at": None,
        }])

        response = self.client.delete(f"{KEYS}/{created['id']}")
        self.assertEqual((response.status_code, response.json()), (200, {"status": "ok"}))
        self.assertEqual(self.client.get(KEYS).json()["total"], 0)
        response = self.client.delete(f"{KEYS}/{created['id']}")
        self.assertEqual(
            (response.status_code, response.json()),
            (404, {"detail": "Ingest key not found"}),
        )

    def test_env_token_flag_is_reported(self):
        settings.ingest_token = SHARED
        self.create_key()
        self.assertIs(self.client.get(KEYS).json()["env_token_set"], True)

    def test_admin_routes_require_admin_auth(self):
        created = self.create_key()
        settings.auth_mode = "auto"
        settings.admin_token = ADMIN_TOKEN
        for method, path in (
            ("GET", KEYS),
            ("POST", KEYS),
            ("DELETE", f"{KEYS}/{created['id']}"),
        ):
            with self.subTest(method=method, path=path):
                response = self.client.request(
                    method, path, json={} if method == "POST" else None
                )
                self.assertEqual(response.status_code, 401, response.text)
        # The key itself is not an admin credential.
        response = self.client.get(KEYS, headers=bearer(created["key"]))
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.client.get(KEYS, headers=bearer(ADMIN_TOKEN)).status_code, 200)
        response = self.client.delete(
            f"{KEYS}/{created['id']}", headers=bearer(ADMIN_TOKEN)
        )
        self.assertEqual(response.status_code, 200)


class IngestKeyAuthTest(ApiCase):
    def create_key(self):
        response = self.client.post(KEYS, json={})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def key_row(self, key_id):
        items = self.client.get(KEYS).json()["items"]
        return next(item for item in items if item["id"] == key_id)

    def test_a_key_enables_ingest_auth_and_is_accepted(self):
        settings.ingest_token = ""
        key = self.create_key()
        response = self.client.post(INGEST, json=[event()])
        self.assertEqual(response.status_code, 401)
        response = self.client.post(
            INGEST, json=[event()], headers=bearer("not-the-key-0123456789")
        )
        self.assertEqual(response.status_code, 401)
        body = self.ingest([event(message="keyed")], headers=bearer(key["key"]))
        self.assertEqual(body["inserted"], 1)
        self.assertEqual(self.rows("SELECT message FROM events"), [{"message": "keyed"}])

    def test_both_bulk_routes_accept_a_key(self):
        settings.ingest_token = ""
        key = self.create_key()
        body = ndjson([winlogbeat_doc("bulk")])
        for path in BULK_PATHS:
            with self.subTest(path=path):
                self.assertEqual(self.bulk(body, path=path).status_code, 401)
                self.assertEqual(
                    self.bulk(body, path=path,
                              headers=bearer("wrong-key-0123456789")).status_code, 401
                )
                response = self.bulk(body, path=path, headers=bearer(key["key"]))
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json()["items"][0]["index"]["status"], 201)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 2)

    def test_env_token_remains_accepted_alongside_keys(self):
        settings.ingest_token = SHARED
        key = self.create_key()
        self.ingest([event(host="shared-host", message="shared")], headers=bearer(SHARED))
        self.ingest([event(host="keyed-host", message="keyed")], headers=bearer(key["key"]))
        self.assertEqual(
            sorted(row["message"] for row in self.rows("SELECT message FROM events")),
            ["keyed", "shared"],
        )
        # The key records the event that presented it, not the shared-token one.
        row = self.key_row(key["id"])
        self.assertEqual(row["computer"], "keyed-host")
        self.assertIsNotNone(row["last_used_at"])

    def test_deleting_a_key_revokes_it_immediately(self):
        settings.ingest_token = ""
        key = self.create_key()
        other = self.create_key()
        self.ingest([event()], headers=bearer(key["key"]))
        self.assertEqual(self.client.delete(f"{KEYS}/{key['id']}").status_code, 200)
        response = self.client.post(INGEST, json=[event()], headers=bearer(key["key"]))
        self.assertEqual(response.status_code, 401)
        # With the other key still accepted, auth is still required.
        self.ingest([event()], headers=bearer(other["key"]))
        # Removing the last key and leaving the env token unset reopens ingest.
        self.assertEqual(self.client.delete(f"{KEYS}/{other['id']}").status_code, 200)
        response = self.client.post(INGEST, json=[event(message="open")])
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["inserted"], 1)

    def test_heartbeat_and_probe_lookup_require_a_key(self):
        settings.ingest_token = ""
        key = self.create_key()
        heartbeat = {"heartbeat": True, "source_computer": "HB1"}
        probe = {"probe_lookup": PROBE, "source_computer": "PR1"}
        for payload in (heartbeat, probe):
            with self.subTest(payload=sorted(payload)):
                self.assertEqual(
                    self.client.post(INGEST, json=payload).status_code, 401
                )
                response = self.client.post(
                    INGEST, json=payload, headers=bearer(key["key"])
                )
                self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.key_row(key["id"])["computer"], "HB1")

    def test_a_key_does_not_authenticate_the_admin_api(self):
        key = self.create_key()
        settings.auth_mode = "auto"
        settings.admin_token = ADMIN_TOKEN
        for path in ("/api/v1/events", "/api/v1/config", KEYS):
            with self.subTest(path=path):
                response = self.client.get(path, headers=bearer(key["key"]))
                self.assertEqual(response.status_code, 401, response.text)


class MachineAssociationTest(ApiCase):
    def create_key(self):
        response = self.client.post(KEYS, json={})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def key_row(self, key_id):
        items = self.client.get(KEYS).json()["items"]
        return next(item for item in items if item["id"] == key_id)

    def test_every_ingest_shape_records_the_machine(self):
        settings.ingest_token = ""
        cases = (
            ("single", event(host="host-single"), "host-single"),
            ("array", [event(host="host-array")], "host-array"),
            ("wrapped", {"events": [event(host="host-wrapped")]}, "host-wrapped"),
            ("heartbeat", {"heartbeat": True, "source_computer": "host-heartbeat"},
             "host-heartbeat"),
            ("heartbeat computer alias",
             {"heartbeat": True, "computer": "host-heartbeat-alias"},
             "host-heartbeat-alias"),
            ("probe", {"probe_lookup": PROBE, "source_computer": "host-probe"},
             "host-probe"),
            ("computer alias", {
                "computer": "host-alias", "channel": "Security", "event_id": 4624,
                "level": "info", "message": "m",
            }, "host-alias"),
        )
        for label, payload, expected in cases:
            with self.subTest(label=label):
                key = self.create_key()
                self.ingest(payload, headers=bearer(key["key"]))
                row = self.key_row(key["id"])
                self.assertEqual(row["computer"], expected)
                self.assertIsNotNone(row["last_used_at"])

    def test_winlogbeat_bulk_records_host_name(self):
        settings.ingest_token = ""
        key = self.create_key()
        response = self.bulk(
            ndjson([winlogbeat_doc("bulk", host="WIN-HOST")]),
            headers=bearer(key["key"]),
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.key_row(key["id"])["computer"], "WIN-HOST")

    def test_unused_key_has_no_machine(self):
        settings.ingest_token = ""
        key = self.create_key()
        row = self.key_row(key["id"])
        self.assertIsNone(row["computer"])
        self.assertIsNone(row["last_used_at"])

    def test_first_machine_wins_and_last_used_is_throttled(self):
        settings.ingest_token = ""
        key = self.create_key()
        self.ingest([event(host="host-one")], headers=bearer(key["key"]))
        first = self.key_row(key["id"])
        self.assertEqual(first["computer"], "host-one")
        self.assertIsNotNone(first["last_used_at"])

        self.ingest([event(host="host-two")], headers=bearer(key["key"]))
        second = self.key_row(key["id"])
        self.assertEqual(second["computer"], "host-one")
        self.assertEqual(second["last_used_at"], first["last_used_at"])

        self.execute(
            "UPDATE ingest_keys SET last_used_at = '2000-01-01 00:00:00' WHERE id = ?",
            (key["id"],),
        )
        self.ingest([event(host="host-three")], headers=bearer(key["key"]))
        third = self.key_row(key["id"])
        self.assertEqual(third["computer"], "host-one")
        self.assertNotEqual(third["last_used_at"], "2000-01-01 00:00:00")
        self.assertIsNotNone(third["last_used_at"])

    def test_a_key_in_event_content_is_redacted(self):
        settings.ingest_token = ""
        key = self.create_key()
        self.ingest(
            [event(message=f"leaked {key['key']} in a log line")],
            headers=bearer(key["key"]),
        )
        stored = self.scalar("SELECT message FROM events")
        self.assertNotIn(key["key"], stored)
        self.assertIn("[redacted]", stored)


class IngestKeyHealthTest(ApiCase):
    def test_health_uses_accepted_keys_without_a_new_connection(self):
        response = self.client.post(KEYS, json={})
        key = response.json()
        settings.auth_mode = "auto"
        settings.admin_token = ADMIN_TOKEN
        headers = bearer(ADMIN_TOKEN)
        response = self.client.get("/api/v1/health", headers=headers)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertIs(body["ingest_auth"]["token_set"], True)
        check = next(c for c in body["checks"] if c["name"] == "ingest_auth")
        self.assertNotEqual(check["detail"], "no ingest token required")
        # The key is still usable for ingest and still is not an admin credential.
        self.assertEqual(
            self.client.post(INGEST, json=[event()], headers=bearer(key["key"])).status_code,
            200,
        )


class LinuxHelperKeyTest(ApiCase):
    def setUp(self):
        super().setUp()
        self._saved_public_url = settings.public_url
        self.addCleanup(lambda: setattr(settings, "public_url", self._saved_public_url))
        settings.public_url = "http://192.0.2.10:8000"
        settings.ingest_token = ""

    def create_key(self):
        response = self.client.post(KEYS, json={})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def test_authenticated_key_id_is_embedded(self):
        key = self.create_key()
        response = self.client.get(LINUX, params={"key_id": key["id"]})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["key_id"], key["id"])
        self.assertEqual(body["token"], key["key"])
        self.assertIs(body["token_required"], True)
        self.assertEqual(body["token_delivery"], "embedded")
        self.assertIn(f"COLLECTOR_TOKEN='{key['key']}'", body["script"])
        self.assertIn("TOKEN_REQUIRED=1", body["script"])

        response = self.client.get(LINUX_ALIAS, params={"key_id": key["id"]})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["token"], key["key"])
        self.assertEqual(response.json()["key_id"], key["id"])

    def test_missing_key_id_is_404(self):
        response = self.client.get(LINUX, params={"key_id": 999})
        self.assertEqual(
            (response.status_code, response.json()),
            (404, {"detail": "Ingest key not found"}),
        )

    def test_signed_out_key_id_is_ignored(self):
        key = self.create_key()
        settings.auth_mode = "auto"
        settings.admin_token = ADMIN_TOKEN
        response = self.client.get(LINUX, params={"key_id": key["id"]})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["token"], "")
        self.assertIsNone(body["key_id"])
        self.assertIs(body["token_required"], True)
        self.assertNotIn(key["key"], body["script"])
        # An unknown key id is not even looked up when signed out.
        self.assertEqual(
            self.client.get(LINUX, params={"key_id": 999}).status_code, 200
        )
        response = self.client.get(
            LINUX, params={"key_id": key["id"]}, headers=bearer(ADMIN_TOKEN)
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["token"], key["key"])

    def test_get_without_key_id_does_not_mint_and_reports_required(self):
        response = self.client.get(LINUX)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIs(response.json()["token_required"], False)
        self.assertIsNone(response.json()["key_id"])
        self.assertEqual(self.client.get(KEYS).json()["total"], 0)

        key = self.create_key()
        response = self.client.get(LINUX)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertIs(body["token_required"], True)
        self.assertEqual(body["token"], "")
        self.assertIsNone(body["key_id"])
        self.assertIn("TOKEN_REQUIRED=1", body["script"])
        self.assertEqual(self.client.get(KEYS).json()["total"], 1)
        self.assertEqual(self.client.get(KEYS).json()["items"][0]["id"], key["id"])

    def test_shared_env_token_is_still_used_without_key_id(self):
        settings.ingest_token = SHARED
        response = self.client.get(LINUX)
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["token"], SHARED)
        self.assertIs(body["token_required"], True)
        self.assertIsNone(body["key_id"])
        self.assertIn(f"COLLECTOR_TOKEN='{SHARED}'", body["script"])


if __name__ == "__main__":
    unittest.main()
