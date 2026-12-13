"""The Windows Helper defaults to Windows agentless (native WEF).

The default is a contract, not just UI copy: ``GET /api/v1/helper/windows``
with no ``forwarder`` parameter must generate the WEF script, unknown values
must fall back to WEF, and every explicit value must still select its own
block. The WEF instructions must name the client-certificate prerequisite,
because the page shows the certificate card before the script download.

The laptop script keeps its on-demand PowerShell implementation; it is not a
Windows Helper forwarder and must not inherit the WEF default.
"""
import asyncio
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import database
from app.config import settings
from app.database import init_db
from app.main import app
from app.windows_helper import (
    DEFAULT_FORWARDER,
    FORWARDERS,
    FORWARDER_NAMES,
    generate_windows_script,
    get_instructions,
    normalize_forwarder,
)

WINDOWS = "/api/v1/helper/windows"
WINDOWS_ALIAS = "/api/v1/config/windows-helper"
LAPTOP = "/api/v1/config/laptop-script"
SAVED = ("auth_mode", "public_url", "wef_hostname", "ingest_token")


def begin(forwarder: str) -> str:
    return f"# ==== EVENT HORIZON FORWARDER: {forwarder} BEGIN ===="


class DefaultForwarderTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in SAVED}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = "none"
        settings.public_url = "http://192.0.2.10:8000"
        settings.wef_hostname = ""
        settings.ingest_token = ""
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def get(self, path=WINDOWS, **params):
        response = self.client.get(path, params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_default_constant_and_normalizer(self):
        self.assertEqual(DEFAULT_FORWARDER, "wef")
        self.assertEqual(FORWARDERS[0], "wef")
        for value in (None, "", "  ", "unknown", "powershell2"):
            with self.subTest(value=value):
                self.assertEqual(normalize_forwarder(value), "wef")

    def test_generator_default_is_wef(self):
        script = generate_windows_script(collector_ip="192.0.2.10")
        self.assertIn(begin("wef"), script)
        self.assertNotIn(begin("powershell"), script)

    def test_api_default_is_wef_on_both_routes(self):
        for path in (WINDOWS, WINDOWS_ALIAS):
            with self.subTest(path=path):
                body = self.get(path)
                self.assertEqual(body["forwarder"], "wef")
                self.assertEqual(body["forwarder_name"], FORWARDER_NAMES["wef"])
                self.assertIs(body["token_required"], False)
                self.assertIn(begin("wef"), body["script"])

    def test_unknown_forwarder_falls_back_to_wef(self):
        for value in ("nope", "PowerShell1", "wef2"):
            with self.subTest(value=value):
                body = self.get(forwarder=value)
                self.assertEqual(body["forwarder"], "wef")
                self.assertIn(begin("wef"), body["script"])

    def test_each_explicit_forwarder_still_returns_its_own_script(self):
        for forwarder in FORWARDERS:
            with self.subTest(forwarder=forwarder):
                body = self.get(forwarder=forwarder)
                self.assertEqual(body["forwarder"], forwarder)
                self.assertEqual(body["forwarder_name"], FORWARDER_NAMES[forwarder])
                self.assertIn(begin(forwarder), body["script"])
                for other in FORWARDERS:
                    if other != forwarder:
                        self.assertNotIn(begin(other), body["script"])

    def test_default_instructions_name_the_wef_certificate_prerequisite(self):
        body = self.get()
        text = "\n".join(body["instructions"])
        self.assertIn("mutual TLS", text)
        self.assertIn("Windows agentless (native WEF)", text)
        self.assertIn("wef-client.pfx", text)
        self.assertIn("wef-client.password", text)
        self.assertIn("before you run the script", text)
        self.assertIn("OpenWEC sidecar", text)
        # get_instructions has the same default as the route.
        self.assertEqual(get_instructions()[-1], get_instructions("wef")[-1])

    def test_laptop_script_keeps_its_on_demand_powershell_implementation(self):
        body = self.get(LAPTOP)
        self.assertEqual(body["filename"], "event-horizon-laptop.ps1")
        self.assertNotIn(begin("wef"), body["script"])
        self.assertNotIn(begin("powershell"), body["script"])


if __name__ == "__main__":
    unittest.main()
