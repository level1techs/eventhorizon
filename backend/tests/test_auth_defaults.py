"""Login by default: a generated admin token, a minimal public health check,
browser hardening headers, no cross-origin access, and no public API docs."""
import asyncio
import os
import stat
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import ADMIN_TOKEN_FILE, ensure_admin_credential, settings
from app.database import init_db
from app.main import SECURITY_HEADERS, app

AUTH_FIELDS = ("auth_mode", "admin_token", "admin_user", "admin_password", "storage_dir")


class _IsolatedSettings(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in AUTH_FIELDS}
        settings.auth_mode = "auto"
        settings.admin_token = ""
        settings.admin_user = ""
        settings.admin_password = ""
        settings.storage_dir = self.tmp.name
        self.path = Path(self.tmp.name) / ADMIN_TOKEN_FILE

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(settings, name, value)
        self.tmp.cleanup()


class EnsureAdminCredentialTest(_IsolatedSettings):
    def test_generates_an_owner_only_token_on_first_start(self):
        self.assertEqual(ensure_admin_credential(), str(self.path))
        token = self.path.read_text(encoding="utf-8").strip()
        self.assertGreaterEqual(len(token), 40)
        self.assertEqual(settings.admin_token, token)
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertTrue(auth_module.auth_enabled())

    def test_reuses_the_stored_token(self):
        ensure_admin_credential()
        first = settings.admin_token
        settings.admin_token = ""
        ensure_admin_credential()
        self.assertEqual(settings.admin_token, first)

    def test_tightens_loose_permissions(self):
        self.path.write_text("existing-token\n", encoding="utf-8")
        os.chmod(self.path, 0o644)
        ensure_admin_credential()
        self.assertEqual(settings.admin_token, "existing-token")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_configured_credentials_win(self):
        settings.admin_token = "from-env"
        self.assertIsNone(ensure_admin_credential())
        self.assertEqual(settings.admin_token, "from-env")
        settings.admin_token = ""
        settings.admin_user, settings.admin_password = "admin", "pw"
        self.assertIsNone(ensure_admin_credential())
        self.assertFalse(self.path.exists())

    def test_explicit_none_stays_open(self):
        settings.auth_mode = "none"
        self.assertIsNone(ensure_admin_credential())
        self.assertFalse(self.path.exists())
        self.assertFalse(auth_module.auth_enabled())

    def test_refuses_to_start_when_the_token_cannot_be_stored(self):
        settings.storage_dir = str(Path(self.tmp.name) / "missing" / "dir")
        with self.assertRaises(RuntimeError) as ctx:
            ensure_admin_credential()
        self.assertIn("WELC_AUTH_MODE=none", str(ctx.exception))
        self.assertEqual(settings.admin_token, "")


class AuthOnByDefaultHttpTest(_IsolatedSettings):
    def setUp(self):
        super().setUp()
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        ensure_admin_credential()
        self.auth = {"Authorization": f"Bearer {settings.admin_token}"}
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        database.DB_PATH = self._old_db_path
        super().tearDown()

    def test_admin_api_requires_the_token(self):
        self.assertEqual(self.client.get("/api/v1/config").status_code, 401)
        wrong = {"Authorization": "Bearer not-the-token"}
        self.assertEqual(self.client.get("/api/v1/config", headers=wrong).status_code, 401)
        self.assertEqual(self.client.get("/api/v1/config", headers=self.auth).status_code, 200)

    def test_public_health_is_liveness_only(self):
        self.assertEqual(self.client.get("/api/v1/health").json(), {"status": "ok"})
        full = self.client.get("/api/v1/health", headers=self.auth).json()
        for key in ("version", "auth", "tls", "checks"):
            self.assertIn(key, full)

    def test_security_headers_on_every_kind_of_response(self):
        responses = {
            "401": self.client.get("/api/v1/config"),
            "json": self.client.get("/api/v1/health"),
            "spa shell": self.client.get("/computers/1"),
            "404": self.client.get("/api/v1/nope", headers=self.auth),
        }
        for kind, response in responses.items():
            for name, value in SECURITY_HEADERS.items():
                self.assertEqual(response.headers.get(name), value, (kind, name))

    def test_no_cross_origin_access_by_default(self):
        origin = {"Origin": "https://attacker.example"}
        response = self.client.get("/api/v1/health", headers=origin)
        self.assertNotIn("access-control-allow-origin", response.headers)
        preflight = self.client.options(
            "/api/v1/config", headers={**origin, "Access-Control-Request-Method": "GET"}
        )
        self.assertNotIn("access-control-allow-origin", preflight.headers)

    def test_api_docs_are_off_by_default(self):
        for path in ("/docs", "/redoc", "/openapi.json"):
            body = self.client.get(path).text
            self.assertNotIn("swagger", body.lower(), path)
            self.assertNotIn('"openapi"', body, path)


if __name__ == "__main__":
    unittest.main()
