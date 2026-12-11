"""The ingest token never appears in Windows or laptop script text.

PowerShell logs a script block's whole text (event 4104) whenever it contains
one of a list of suspicious terms, even with script block logging off, and the
forwarders ship that log to the collector. So the token comes from a file:
``-IngestTokenFile`` or ``ingest.token`` next to the script, moved into the
protected folder, and read from there at run time.
"""
import asyncio
import inspect
import re
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import database
from app.config import settings
from app.database import init_db
from app.helper_inputs import require_embeddable_token
from app.laptop_helper import generate_laptop_script
from app.main import app
from app.windows_helper import (
    FORWARDERS,
    build_forwarding_section,
    generate_windows_script,
    get_forwarder_step,
)
from tests import helper_renders

TOKEN = "Tok3n.marker_7Q~x+y/z=9-0"
ADMIN = "admin-token-for-helper-tests-0123456789"
SAVED = ("auth_mode", "admin_token", "admin_user", "admin_password", "public_url",
         "wef_hostname", "ingest_token")
STEP_1 = "Write-Step 'Enabling audit policy subcategories'"
AGENTS = ("nxlog", "fluentbit", "winlogbeat")


class NoTokenInAnyScriptTest(unittest.TestCase):
    """Signed in, with a token configured: the token reaches the response, never a script."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in SAVED}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = "bearer"
        settings.admin_token = ADMIN
        settings.admin_user = settings.admin_password = ""
        settings.public_url = "https://collector.example.lan:8443"
        settings.wef_hostname = ""
        settings.ingest_token = TOKEN
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def get(self, path, **params):
        response = self.client.get(path, params=params,
                                   headers={"Authorization": "Bearer " + ADMIN})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_windows_and_laptop_scripts_carry_no_token(self):
        for forwarder in FORWARDERS:
            for profile in ("standard", "hardened"):
                with self.subTest(forwarder=forwarder, profile=profile):
                    body = self.get("/api/v1/helper/windows", forwarder=forwarder, profile=profile)
                    for text in (body["script"], body["forwarder_step"]["command"],
                                 "\n".join(body["instructions"])):
                        self.assertNotIn(TOKEN, text)
                    expected = "" if forwarder == "wef" else TOKEN
                    self.assertEqual(body["token"], expected)
        body = self.get("/api/v1/config/laptop-script")
        self.assertNotIn(TOKEN, body["script"])
        self.assertEqual(body["token"], TOKEN)


class GeneratorApiTest(unittest.TestCase):
    def test_windows_generators_take_no_token(self):
        for function in (generate_windows_script, build_forwarding_section,
                         get_forwarder_step, generate_laptop_script):
            with self.subTest(function=function.__name__):
                parameters = inspect.signature(function).parameters
                self.assertNotIn("token", parameters)
                self.assertIn("token_required", parameters)


class SetupScriptTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.windows_scripts()["windows/powershell/standard/http/token"]

    def test_token_comes_from_a_file_and_is_installed_before_step_1(self):
        self.assertIn("    [string]$IngestTokenFile = ''", self.script)
        self.assertIn("$TokenRequired = $true\n", self.script)
        self.assertIn("$TokenFile     = Join-Path $EhDir 'ingest.token'", self.script)
        order = [
            "$TokenSource = Find-IngestTokenSource $IngestTokenFile",
            "if (-not (Initialize-EhDirectory $EhDir)) {",
            "if (-not (Install-IngestToken $TokenSource $TokenFile)) {",
            STEP_1,
        ]
        positions = [self.script.index(needle) for needle in order]
        self.assertEqual(positions, sorted(positions))

    def test_missing_or_unusable_token_stops_before_anything_changes(self):
        check = self.script[self.script.index("$TokenSource = Find-IngestTokenSource"):
                            self.script.index("if (-not (Initialize-EhDirectory $EhDir)) {")]
        self.assertIn("} elseif ($TokenRequired -and -not [System.IO.File]::Exists($TokenFile)) {", check)
        self.assertEqual(check.count("exit 3"), 2)
        self.assertIn("download ingest.token from the Windows Helper page", check)
        self.assertIn("-IngestTokenFile <path>", check)

    def test_token_functions_use_dotnet_calls_only(self):
        source = helper_renders.function_text(self.script, "Read-IngestTokenSource")
        self.assertIn("$t = [System.IO.File]::ReadAllText($Source).Trim()", source)
        self.assertIn("if ($t -notmatch '^[A-Za-z0-9._~+/=-]{1,512}$') {", source)
        install = helper_renders.function_text(self.script, "Install-IngestToken")
        self.assertIn("[System.IO.File]::WriteAllText($Destination, $script:EhTokenText, "
                      "[System.Text.Encoding]::ASCII)", install)
        self.assertIn("$written = ($t -ceq $script:EhTokenText)", install)
        self.assertIn("[System.IO.File]::Delete($Source)", install)
        self.assertIn("could not be deleted; delete it by hand", install)

    def test_the_script_accepts_exactly_the_tokens_the_collector_can_hand_out(self):
        pattern = re.compile(r"^[A-Za-z0-9._~+/=-]{1,512}$")
        for value in ("abc", "tok_EN.123-xyz", "a+b/c=", "~", TOKEN):
            self.assertEqual(require_embeddable_token(value), value)
            self.assertTrue(pattern.match(value), value)
        for value in ("a'b", "a b", "a$b", "a`b", "a;b"):
            self.assertFalse(pattern.match(value), value)
            with self.assertRaises(ValueError):
                require_embeddable_token(value)

    def test_the_forwarder_reads_the_token_at_run_time(self):
        forwarder = helper_renders.here_string(self.script, "forwardCode")
        self.assertIn("$TokenRequired = $true\n", forwarder)
        self.assertIn("$TokenFile = Join-Path $StateDir 'ingest.token'", forwarder)
        self.assertIn("$script:EhToken = [System.IO.File]::ReadAllText($TokenFile).Trim()", forwarder)
        self.assertIn("if ($TokenRequired -and -not $script:EhToken) {\n"
                      "    Save-ForwardStatus 'token-missing' 0 ('no ingest token at ' + $TokenFile)\n"
                      "    exit 3\n}", forwarder)
        open_script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        self.assertIn("$TokenRequired = $false\n", helper_renders.here_string(open_script, "forwardCode"))


class AgentConfigTest(unittest.TestCase):
    def test_agents_read_the_installed_token_and_never_write_a_tokenless_config(self):
        for agent in AGENTS:
            with self.subTest(agent=agent):
                script = helper_renders.windows_scripts()[f"windows/{agent}/standard/http/token"]
                block = helper_renders.forwarder_block(script, agent)
                self.assertIn("$Token = [System.IO.File]::ReadAllText($TokenFile).Trim()", block)
                self.assertIn("} elseif ($TokenRequired -and -not $Token) {", block)
                self.assertIn("Bearer $Token", block)
                open_script = helper_renders.windows_scripts()[f"windows/{agent}/standard/http/open"]
                self.assertNotIn("Bearer $Token", helper_renders.forwarder_block(open_script, agent))


class WefTest(unittest.TestCase):
    def test_wef_scripts_have_no_token_logic(self):
        for key, script in helper_renders.windows_scripts().items():
            if "/wef/" not in key:
                continue
            with self.subTest(script=key):
                for needle in ("IngestTokenFile", "$TokenFile", "$TokenRequired", "Install-IngestToken",
                               "$Token", "exit 3"):
                    self.assertNotIn(needle, script)


class SysmonConfigFetchTest(unittest.TestCase):
    def test_the_public_sysmon_endpoint_gets_no_credentials(self):
        for key, script in helper_renders.powershell_renders().items():
            for line in script.splitlines():
                if "sysmon-config" in line or "$ConfigUrl" in line or "$ConfigMetaUrl" in line:
                    with self.subTest(render=key, line=line.strip()):
                        self.assertNotIn("-Headers", line)


class LaptopTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.laptop_scripts()["laptop/standard/http/token"]

    def test_token_file_is_found_before_changes_and_installed_in_the_state_folder(self):
        self.assertIn("    [string]$IngestTokenFile = ''", self.script)
        order = [
            "$TokenSource = Find-IngestTokenSource $IngestTokenFile",
            "if (-not (Initialize-EhDirectory $StateDir)) {",
            "if (-not (Install-IngestToken $TokenSource $TokenFile)) {",
            "if ($Configure -and -not $WhatIf) {",
        ]
        positions = [self.script.index(needle) for needle in order]
        self.assertEqual(positions, sorted(positions))

    def test_the_token_never_travels_through_the_pipeline(self):
        reader = helper_renders.function_text(self.script, "Read-IngestToken")
        self.assertIn("$script:EhToken = $t", reader)
        self.assertIsNone(re.search(r"return \$", reader))
        self.assertNotIn("Get-Content", reader)
        self.assertNotIn("$env:LOCALAPPDATA", reader)


if __name__ == "__main__":
    unittest.main()
