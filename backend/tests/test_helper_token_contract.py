"""The ingest-token contract between the helper routes and their scripts.

* ``token_required`` is the collector's state, reported to every caller and
  per forwarder: native WEF never uses the ingest token.
* ``token_delivery`` says how a script gets the token.
* A script generated without a token the collector requires stops with exit
  code 3 before it changes anything on the host.
"""
import asyncio
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import database
from app.config import settings
from app.database import init_db
from app.laptop_helper import generate_laptop_script
from app.linux_helper import generate_linux_script
from app.main import app
from app.windows_helper import FORWARDERS, generate_windows_script

TOKEN = "tok_EN.123-xyz"
ADMIN = "admin-token-for-helper-tests-0123456789"
SAVED = ("auth_mode", "admin_token", "admin_user", "admin_password", "public_url",
         "wef_hostname", "ingest_token")
WINDOWS = "/api/v1/helper/windows"
LINUX = "/api/v1/helper/linux"
LAPTOP = "/api/v1/config/laptop-script"
AGENT_FORWARDERS = tuple(f for f in FORWARDERS if f != "wef")
STEP_1 = "Write-Step 'Enabling audit policy subcategories'"


class HelperTokenRouteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in SAVED}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = "bearer"
        settings.admin_token = ADMIN
        settings.admin_user = ""
        settings.admin_password = ""
        settings.public_url = "http://192.0.2.10:8000"
        settings.wef_hostname = ""
        settings.ingest_token = TOKEN
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def get(self, path, signed_in=False, **params):
        headers = {"Authorization": "Bearer " + ADMIN} if signed_in else {}
        response = self.client.get(path, params=params, headers=headers)
        self.assertEqual(response.status_code, 200, (path, params, response.text))
        return response.json()

    def test_signed_out_windows_callers_learn_that_a_token_is_required(self):
        for forwarder in AGENT_FORWARDERS:
            with self.subTest(forwarder=forwarder):
                body = self.get(WINDOWS, forwarder=forwarder)
                self.assertIs(body["token_required"], True)
                self.assertEqual(body["token_delivery"], "file")
                self.assertEqual(body["token"], "")
                self.assertNotIn(TOKEN, body["script"])
                self.assertIn("$TokenRequired = $true", body["script"])
                self.assertIn("exit 3", body["script"])

    def test_signed_in_windows_callers_receive_the_token(self):
        body = self.get(WINDOWS, signed_in=True, forwarder="powershell")
        self.assertEqual(body["token"], TOKEN)
        self.assertIs(body["token_required"], True)
        self.assertEqual(body["token_delivery"], "file")
        self.assertNotIn(TOKEN, body["script"])

    def test_wef_never_requires_or_receives_the_ingest_token(self):
        for signed_in in (False, True):
            with self.subTest(signed_in=signed_in):
                body = self.get(WINDOWS, signed_in=signed_in, forwarder="wef")
                self.assertIs(body["token_required"], False)
                self.assertEqual(body["token"], "")
                self.assertNotIn(TOKEN, body["script"])
                self.assertNotIn("exit 3", body["script"])

    def test_linux_reports_the_requirement_and_embeds_only_for_signed_in_callers(self):
        body = self.get(LINUX)
        self.assertIs(body["token_required"], True)
        self.assertEqual(body["token_delivery"], "embedded")
        self.assertEqual(body["token"], "")
        self.assertIn("TOKEN_REQUIRED=1", body["script"])
        self.assertIn("COLLECTOR_TOKEN=''", body["script"])
        body = self.get(LINUX, signed_in=True)
        self.assertIn("TOKEN_REQUIRED=1", body["script"])
        self.assertIn("COLLECTOR_TOKEN='" + TOKEN + "'", body["script"])

    def test_laptop_reports_file_delivery(self):
        body = self.get(LAPTOP, signed_in=True)
        self.assertIs(body["token_required"], True)
        self.assertEqual(body["token_delivery"], "file")
        self.assertIn("$TokenRequired = $true", body["script"])
        self.assertNotIn(TOKEN, body["script"])

    def test_open_ingest_requires_no_token(self):
        settings.ingest_token = ""
        for forwarder in FORWARDERS:
            with self.subTest(forwarder=forwarder):
                body = self.get(WINDOWS, forwarder=forwarder)
                self.assertIs(body["token_required"], False)
                if forwarder == "wef":
                    self.assertNotIn("exit 3", body["script"])
                else:
                    self.assertIn("$TokenRequired = $false", body["script"])
        body = self.get(LINUX)
        self.assertIs(body["token_required"], False)
        self.assertIn("TOKEN_REQUIRED=0", body["script"])
        body = self.get(LAPTOP, signed_in=True)
        self.assertIs(body["token_required"], False)
        self.assertIn("$TokenRequired = $false", body["script"])


class ScriptsStopWithoutARequiredTokenTest(unittest.TestCase):
    def test_windows_stops_before_step_1(self):
        for forwarder in AGENT_FORWARDERS:
            with self.subTest(forwarder=forwarder):
                script = generate_windows_script(
                    collector_ip="192.0.2.10", forwarder=forwarder, token_required=True)
                self.assertIn("exit 3", script)
                self.assertLess(script.index("exit 3"), script.index(STEP_1))

    def test_windows_requires_a_token_only_when_asked_and_never_for_wef(self):
        for forwarder in AGENT_FORWARDERS:
            with self.subTest(forwarder=forwarder):
                script = generate_windows_script(
                    collector_ip="192.0.2.10", forwarder=forwarder, token_required=False)
                self.assertIn("$TokenRequired = $false", script)
        wef = generate_windows_script(collector_ip="192.0.2.10", forwarder="wef",
                                      token_required=True)
        self.assertNotIn("exit 3", wef)
        self.assertNotIn("TokenRequired", wef)

    def test_laptop_resolves_the_token_before_configure(self):
        script = generate_laptop_script(collector_ip="192.0.2.10", token_required=True)
        self.assertIn("$TokenRequired = $true", script)
        self.assertLess(script.index("exit 3"), script.index("if ($Configure -and -not $WhatIf) {"))

    @unittest.skipUnless(shutil.which("bash"), "bash is not installed")
    def test_linux_exits_3_before_preflight(self):
        script = generate_linux_script(collector_ip="192.0.2.10", token="", token_required=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "setup.sh")
            Path(path).write_text(script, encoding="utf-8")
            # A failing sudo keeps the script away from privileges even if the
            # guard were missing; it never gets that far when the guard works.
            stubs = os.path.join(tmp, "bin")
            os.mkdir(stubs)
            sudo = os.path.join(stubs, "sudo")
            Path(sudo).write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            os.chmod(sudo, stat.S_IRWXU)
            env = dict(os.environ, PATH=stubs + os.pathsep + os.environ.get("PATH", ""))
            result = subprocess.run(["bash", path], capture_output=True, text=True,
                                    env=env, stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
        self.assertIn("requires an ingest token", result.stderr)
        self.assertIn("Linux Helper -> Generate Script", result.stderr)
        self.assertIn("Ingest keys -> Show -> Copy", result.stderr)
        self.assertIn("No terminal is attached", result.stderr)
        self.assertNotIn("Preflight (no changes yet)", result.stdout)


if __name__ == "__main__":
    unittest.main()
