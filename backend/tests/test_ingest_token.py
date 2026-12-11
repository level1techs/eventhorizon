"""The ingest token comes from the environment only.

Older releases kept it in <storage_dir>/ingest_token.  The native WEF bridge
only ever gets the token from the environment, so a token only the file held
made the collector reject every WEF event while HTTP forwarders kept working.
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from app import auth, config
from app.config import load_or_generate_token, settings
from app.main import app


class LoadTokenTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = (settings.storage_dir, settings.ingest_token)
        settings.storage_dir = self.tmp.name
        self.file = Path(self.tmp.name) / "ingest_token"

    def tearDown(self):
        settings.storage_dir, settings.ingest_token = self._saved
        self.tmp.cleanup()

    def load(self, env_token=""):
        with mock.patch.object(config, "_ENV_INGEST_TOKEN", env_token):
            load_or_generate_token()
        return settings.ingest_token

    def test_the_environment_sets_the_token(self):
        self.assertEqual(self.load("from-env-token-1234"), "from-env-token-1234")

    def test_a_legacy_file_without_the_variable_refuses_to_start(self):
        self.file.write_text("legacy-token-5678\n")
        with self.assertRaises(RuntimeError) as ctx:
            self.load()
        message = str(ctx.exception)
        self.assertIn("WELC_INGEST_TOKEN=<value>", message)
        self.assertIn(str(self.file), message)
        self.assertIn("delete", message)
        self.assertNotIn("legacy-token-5678", message)  # never echo the secret

    def test_the_variable_wins_and_the_file_is_only_reported(self):
        self.file.write_text("legacy-token-5678\n")
        with self.assertLogs("app.config", level="WARNING") as logs:
            self.assertEqual(self.load("from-env-token-1234"), "from-env-token-1234")
        self.assertIn("ignored", "\n".join(logs.output))

    def test_no_token_anywhere_means_open_ingest(self):
        with self.assertLogs("app.config", level="WARNING") as logs:
            self.assertEqual(self.load(), "")
        self.assertIn("INGEST AUTH DISABLED", "\n".join(logs.output))
        self.file.write_text("\n")  # an empty legacy file holds no token
        self.assertEqual(self.load(), "")

    def test_an_unreadable_legacy_file_refuses_to_start(self):
        self.file.mkdir()  # cannot be read as a file
        with self.assertRaises(RuntimeError):
            self.load()


class RejectionCountTest(unittest.TestCase):
    def setUp(self):
        self._saved = (settings.ingest_token, settings.admin_token, settings.auth_mode)
        settings.ingest_token = "the-right-token-1234"
        # Admin auth on, so no request in these tests reaches a database.
        settings.admin_token = "the-admin-token-for-these-tests-5678"
        settings.auth_mode = "auto"
        self.client = TestClient(app)
        self.before = auth.ingest_rejections()["count"]

    def tearDown(self):
        self.client.close()
        settings.ingest_token, settings.admin_token, settings.auth_mode = self._saved

    def test_rejected_ingest_tokens_are_counted_with_the_time(self):
        wrong = {"Authorization": "Bearer not-the-token"}
        self.assertEqual(self.client.post("/api/v1/events/ingest", json=[], headers=wrong).status_code, 401)
        self.assertEqual(self.client.post("/api/v1/events/ingest", json=[]).status_code, 401)
        state = auth.ingest_rejections()
        self.assertEqual(state["count"], self.before + 2)
        self.assertRegex(state["last_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_bulk_ingest_rejections_are_counted_too(self):
        wrong = {"Authorization": "Bearer not-the-token", "Content-Type": "application/x-ndjson"}
        for path in ("/api/v1/events/_bulk", "/_bulk"):
            self.assertEqual(self.client.post(path, content=b"{}\n", headers=wrong).status_code, 401)
        self.assertEqual(auth.ingest_rejections()["count"], self.before + 2)

    def test_admin_rejections_are_not_ingest_rejections(self):
        response = self.client.get("/api/v1/config", headers={"Authorization": "Bearer nope"})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(auth.ingest_rejections()["count"], self.before)


if __name__ == "__main__":
    unittest.main()
