"""The collector CA is pinned before it becomes a trusted root.

The WEF block took its IssuerCA from a fingerprint fetched at run time and
installed whatever PEM it downloaded into LocalMachine\\Root, staged in
%TEMP%. The laptop script did the same on https. Both now carry the CA's
SHA-1 and SHA-256 from generation time and refuse any other CA.
"""
import asyncio
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import database, wefcert
from app.config import settings
from app.database import init_db
from app.main import app
from app.windows_helper import build_forwarding_section
from tests import helper_renders


class WefPinTest(unittest.TestCase):
    def setUp(self):
        self.script = helper_renders.windows_scripts()["windows/wef/standard/https/open"]
        self.block = helper_renders.forwarder_block(self.script, "wef")

    def test_both_fingerprints_are_embedded(self):
        self.assertIn("$WefCaSha1 = '" + helper_renders.CA_SHA1 + "'", self.block)
        self.assertIn("$WefCaSha256 = '" + helper_renders.CA_SHA256 + "'", self.block)
        self.assertIn("$WefClientCaSha1 = '" + helper_renders.CLIENT_CA_SHA1 + "'", self.block)
        self.assertIn("$WefIssuerCa = $WefClientCaSha1", self.block)
        self.assertNotIn("/api/v1/config/ca-info", self.block)

    def test_the_downloaded_ca_is_checked_before_it_is_trusted(self):
        check = self.block.index("$WefCaProblem = Test-CollectorCa $WefCaPath $WefCaSha1 $WefCaSha256")
        trust = self.block.index("& (Join-Path $SystemDir 'certutil.exe') -addstore -f Root $WefCaPath")
        self.assertLess(check, trust)
        self.assertIn("$WefCaStage = New-EhStagingDir", self.block)
        self.assertIn("Remove-EhStagingDir $WefCaStage", self.block)
        self.assertNotIn("$env:TEMP", self.block)

    def test_an_already_trusted_ca_is_not_downloaded_again(self):
        self.assertIn("} elseif (Test-Path -LiteralPath ('Cert:\\LocalMachine\\Root\\' + $WefCaSha1)) {",
                      self.block)

    def test_no_pin_is_a_failure(self):
        block = build_forwarding_section("wef", "http://192.0.2.10:8000", "192.0.2.10", "8000")
        self.assertIn("$WefCaSha1 = ''", block)
        self.assertIn("this script carries no collector CA fingerprint", block)

    def test_fingerprint_forms_are_normalised(self):
        colon = ":".join(["ab"] * 32)
        block = build_forwarding_section("wef", "http://192.0.2.10:8000", "192.0.2.10", "8000",
                                         ca_sha1=helper_renders.CA_SHA1, ca_sha256=colon)
        self.assertIn("$WefCaSha256 = '" + "AB" * 32 + "'", block)
        block = build_forwarding_section("wef", "http://192.0.2.10:8000", "192.0.2.10", "8000",
                                         ca_sha1=helper_renders.CA_SHA1, ca_sha256="xyz")
        self.assertIn("$WefCaSha256 = ''", block)
        # The client CA pin has its own placeholder and same normalisation.
        colon1 = ":".join(["cd"] * 20)
        block = build_forwarding_section(
            "wef", "http://192.0.2.10:8000", "192.0.2.10", "8000",
            ca_sha1=helper_renders.CA_SHA1, ca_sha256=helper_renders.CA_SHA256,
            client_ca_sha1=colon1,
        )
        self.assertIn("$WefClientCaSha1 = '" + "CD" * 20 + "'", block)
        self.assertIn("$WefIssuerCa = $WefClientCaSha1", block)

    def test_legacy_single_ca_falls_back_to_the_server_ca_pin(self):
        block = build_forwarding_section(
            "wef", "http://192.0.2.10:8000", "192.0.2.10", "8000",
            ca_sha1=helper_renders.CA_SHA1, ca_sha256=helper_renders.CA_SHA256,
        )
        self.assertIn("$WefClientCaSha1 = '" + helper_renders.CA_SHA1 + "'", block)
        self.assertIn("$WefIssuerCa = $WefClientCaSha1", block)


class CaCheckFunctionTest(unittest.TestCase):
    def test_both_fingerprints_must_match(self):
        script = helper_renders.windows_scripts()["windows/wef/standard/https/open"]
        function = helper_renders.function_text(script, "Test-CollectorCa")
        self.assertIn("$hasher = [System.Security.Cryptography.SHA256]::Create()", function)
        self.assertIn("if ($ca.Thumbprint -ne $Sha1 -or $actual256 -ne $Sha256) {", function)
        self.assertIn("generate a new script from the collector", function)


class LaptopPinTest(unittest.TestCase):
    def test_https_configure_trusts_only_the_pinned_ca(self):
        script = helper_renders.laptop_scripts()["laptop/standard/https/token"]
        self.assertIn("$CollectorCaSha1   = '" + helper_renders.CA_SHA1 + "'", script)
        self.assertIn("$CollectorCaSha256 = '" + helper_renders.CA_SHA256 + "'", script)
        check = script.index("$caProblem = Test-CollectorCa $caPath $CollectorCaSha1 $CollectorCaSha256")
        trust = script.index("& (Join-Path $SystemDir 'certutil.exe') -addstore -f Root $caPath")
        self.assertLess(check, trust)
        self.assertIn("$caStage = New-EhStagingDir", script)
        self.assertNotIn("Join-Path $env:TEMP 'eventhorizon-ca.pem'", script)

    def test_without_a_pin_no_ca_is_installed(self):
        script = helper_renders.laptop_scripts()["laptop/standard/http/token"]
        self.assertIn("$CollectorCaSha1   = ''", script)
        self.assertIn("so no CA was installed", script)


class PinRouteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in ("auth_mode", "public_url", "ingest_token")}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = "none"
        settings.ingest_token = ""
        self.client = TestClient(app)
        fingerprints = wefcert.ca_fingerprints()
        self.sha1 = fingerprints["sha1"]
        self.sha256 = fingerprints["sha256"].replace(":", "")
        self.client_sha1 = fingerprints["client_sha1"]

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def script(self, path, **params):
        response = self.client.get(path, params=params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()["script"]

    def test_wef_and_https_laptop_scripts_pin_the_collector_ca(self):
        settings.public_url = "https://collector.example.lan:8443"
        wef = self.script("/api/v1/helper/windows", forwarder="wef")
        self.assertIn("$WefCaSha1 = '" + self.sha1 + "'", wef)
        self.assertIn("$WefCaSha256 = '" + self.sha256 + "'", wef)
        self.assertIn("$WefClientCaSha1 = '" + self.client_sha1 + "'", wef)
        self.assertNotEqual(self.client_sha1, self.sha1)
        laptop = self.script("/api/v1/config/laptop-script")
        self.assertIn("$CollectorCaSha1   = '" + self.sha1 + "'", laptop)
        self.assertIn("$CollectorCaSha256 = '" + self.sha256 + "'", laptop)
        # The laptop trusts the server CA, not the client CA.
        self.assertNotIn(self.client_sha1, laptop)

    def test_http_laptop_scripts_carry_no_pin(self):
        settings.public_url = "http://192.0.2.10:8000"
        laptop = self.script("/api/v1/config/laptop-script")
        self.assertIn("$CollectorCaSha1   = ''", laptop)


if __name__ == "__main__":
    unittest.main()
