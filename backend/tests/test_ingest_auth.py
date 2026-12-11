"""The ingest token on every ingest route.

With WELC_INGEST_TOKEN set, POST /api/v1/events/ingest and both bulk routes
(/api/v1/events/_bulk and the root /_bulk alias Winlogbeat may use) accept a
request only with ``Authorization: Bearer <ingest token>``; a missing or
wrong token is a 401 and stores nothing.  The token is independent of admin
auth: the admin token is not an ingest token, and ingest needs no admin
credential.  A token left in <storage_dir>/ingest_token by an earlier
release, with the variable unset, stops the collector at startup.
"""
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import config
from app.config import settings
from app.main import app
from tests.api_case import (
    ADMIN_TOKEN, INGEST_TOKEN, ApiCase, bearer, event, ndjson, winlogbeat_doc,
)

INGEST = "/api/v1/events/ingest"
BULK_PATHS = ("/api/v1/events/_bulk", "/_bulk")
WRONG = {
    "missing": {},
    "wrong token": bearer("not-the-ingest-token-0123456789"),
    "empty token": {"Authorization": "Bearer "},
    "other scheme": {"Authorization": f"Token {INGEST_TOKEN}"},
    "basic scheme": {"Authorization": f"Basic {INGEST_TOKEN}"},
    "token prefix": bearer(INGEST_TOKEN[:-1]),
}


class IngestTokenTest(ApiCase):
    def setUp(self):
        super().setUp()
        settings.ingest_token = INGEST_TOKEN

    def stored(self):
        return self.scalar("SELECT COUNT(*) FROM events")

    def test_http_ingest_needs_the_token(self):
        for label, headers in WRONG.items():
            with self.subTest(label):
                response = self.client.post(INGEST, json=[event()], headers=headers)
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.json(), {"detail": (
                    "Invalid or missing ingest token. Include header: Authorization: Bearer <token>")})
                self.assertEqual(response.headers["cache-control"], "no-store")
        self.assertEqual(self.stored(), 0)
        body = self.ingest([event(message="accepted")], headers=bearer(INGEST_TOKEN))
        self.assertEqual(body["inserted"], 1)
        self.assertEqual(self.rows("SELECT message FROM events"), [{"message": "accepted"}])

    def test_both_bulk_routes_need_the_token(self):
        body = ndjson([winlogbeat_doc("bulk")])
        for path in BULK_PATHS:
            for label, headers in WRONG.items():
                with self.subTest(path=path, case=label):
                    response = self.bulk(body, path=path, headers=headers)
                    self.assertEqual(response.status_code, 401)
                    error = response.json()
                    self.assertEqual((error["status"], error["error"]["type"]), (401, "security_exception"))
                    self.assertIn("Authorization: Bearer <token>", error["error"]["reason"])
            self.assertEqual(self.stored(), 0)
        for path in BULK_PATHS:
            with self.subTest(path=path, case="right token"):
                response = self.bulk(body, path=path, headers=bearer(INGEST_TOKEN))
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json()["items"][0]["index"]["status"], 201)
        self.assertEqual(self.stored(), 2)

    def test_heartbeats_and_probe_lookups_need_the_token_too(self):
        heartbeat = {"heartbeat": True, "source_computer": "PC1"}
        probe = {"probe_lookup": "0123abcd-0000-4000-8000-0123456789ab", "source_computer": "PC1"}
        for body in (heartbeat, probe):
            with self.subTest(body=sorted(body)):
                self.assertEqual(self.client.post(INGEST, json=body).status_code, 401)
                self.assertEqual(self.client.post(INGEST, json=body, headers=bearer(INGEST_TOKEN)).status_code, 200)
        # The refused heartbeat registered nothing; the accepted one did.
        self.assertEqual(self.rows("SELECT hostname FROM computers"), [{"hostname": "PC1"}])

    def test_a_token_in_the_query_string_is_not_accepted(self):
        response = self.client.post(INGEST, params={"token": INGEST_TOKEN}, json=[event()])
        self.assertEqual(response.status_code, 401)
        response = self.bulk(ndjson([winlogbeat_doc("x")]), path=f"/_bulk?token={INGEST_TOKEN}")
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.stored(), 0)

    def test_the_admin_token_is_not_an_ingest_token(self):
        settings.auth_mode, settings.admin_token = "auto", ADMIN_TOKEN
        self.assertEqual(self.client.post(INGEST, json=[event()], headers=bearer(ADMIN_TOKEN)).status_code, 401)
        self.assertEqual(self.bulk(ndjson([winlogbeat_doc("x")]), headers=bearer(ADMIN_TOKEN)).status_code, 401)
        # The ingest token alone is enough while admin auth is on.
        self.assertEqual(self.ingest([event()], headers=bearer(INGEST_TOKEN))["inserted"], 1)
        # And it opens no admin route.
        self.assertEqual(self.client.get("/api/v1/events", headers=bearer(INGEST_TOKEN)).status_code, 401)

    def test_the_usage_page_stays_reachable(self):
        response = self.client.get(INGEST)  # GET is a help text, not an ingest
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["usage"]["auth"], "Authorization: Bearer <ingest_token>")


class OpenIngestTest(ApiCase):
    def test_without_a_token_ingest_is_open_while_admin_auth_is_on(self):
        settings.auth_mode, settings.admin_token = "auto", ADMIN_TOKEN
        self.assertEqual(self.ingest([event()])["inserted"], 1)
        for path in BULK_PATHS:
            with self.subTest(path=path):
                response = self.bulk(ndjson([winlogbeat_doc("open")]), path=path)
                self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.client.get("/api/v1/events").status_code, 401)


class StartupTest(ApiCase):
    def setUp(self):
        super().setUp()
        saved = (settings.cert_dir, settings.tls_mode)
        self.addCleanup(lambda: (setattr(settings, "cert_dir", saved[0]),
                                 setattr(settings, "tls_mode", saved[1])))
        # Contained, should startup ever get past the token check.
        settings.cert_dir = str(Path(self.tmp.name) / "certs")
        settings.tls_mode = "off"

    def test_a_legacy_token_file_without_the_variable_stops_the_app(self):
        legacy = Path(self.tmp.name) / "ingest_token"
        legacy.write_text("legacy-token-0123456789abcdef\n", encoding="utf-8")
        with mock.patch.object(config, "_ENV_INGEST_TOKEN", ""):
            with self.assertRaises(RuntimeError) as ctx:
                with TestClient(app):
                    self.fail("the collector started with a legacy ingest token file")
        message = str(ctx.exception)
        self.assertIn("WELC_INGEST_TOKEN", message)
        self.assertIn(str(legacy), message)
        self.assertNotIn("legacy-token-0123456789abcdef", message)
        self.assertEqual(settings.ingest_token, "")


if __name__ == "__main__":
    unittest.main()
