"""CA scope readout and the gated CA reissue API.

The server CA is trusted in every guest's Root store, so name constraints can
only be set at CA creation.  The API replaces the CA only in auto mode, only
with confirm=true and only while no computers are enrolled.
"""
import tempfile
import unittest
from pathlib import Path

from cryptography import x509

from app import tlsutil, wefcert
from app.config import settings
from tests.api_case import ApiCase

SCOPE = ["collector.example.lan", "eventhorizon", "localhost"]


class CaScopeApiTest(ApiCase):
    def setUp(self):
        super().setUp()
        self.cert_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.cert_tmp.cleanup)
        saved = {
            name: getattr(settings, name)
            for name in (
                "cert_dir", "tls_mode", "public_url", "wef_hostname",
                "hostname", "tls_extra_sans", "tls_ca_name_constraints", "web_tls",
            )
        }

        def restore():
            for name, value in saved.items():
                setattr(settings, name, value)
            tlsutil._STATUS_CACHE.update(key=None, value=None)
            tlsutil._LISTENER.update(context=None, cert=None, key=None, loaded=None)
            tlsutil._LEGACY_WARNED.clear()

        self.addCleanup(restore)
        tlsutil._LISTENER.update(context=None, cert=None, key=None, loaded=None)
        tlsutil._STATUS_CACHE.update(key=None, value=None)
        tlsutil._LEGACY_WARNED.clear()
        settings.cert_dir = self.cert_tmp.name
        settings.tls_mode = "auto"
        settings.public_url = "https://collector.example.lan"
        settings.wef_hostname = ""
        settings.hostname = "eventhorizon"
        settings.tls_extra_sans = ""
        settings.tls_ca_name_constraints = ""
        settings.web_tls = False
        tlsutil.ensure_certs()

    def tls(self):
        response = self.client.get("/api/v1/config/tls")
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def scope(self, payload):
        return self.client.post("/api/v1/config/tls/ca-scope", json=payload)

    def test_tls_readout_reports_scope_split_and_both_cas(self):
        body = self.tls()
        self.assertTrue(body["enabled"])
        self.assertIsNone(body["ca"]["constraints"])
        self.assertTrue(body["ca"]["split"])
        self.assertFalse(body["server"]["constrained"])
        self.assertTrue(body["ca"]["client_sha1"])
        self.assertTrue(body["ca"]["client_sha256"])
        self.assertNotEqual(body["ca"]["client_sha1"], tlsutil._fingerprint_sha1(
            x509.load_pem_x509_certificate(tlsutil.cert_paths()["ca"].read_bytes())
        ))

    def test_ca_info_returns_server_and_client_fingerprints(self):
        body = self.client.get("/api/v1/config/ca-info").json()
        fingerprints = wefcert.ca_fingerprints()
        self.assertEqual(body["sha1"], fingerprints["sha1"])
        self.assertEqual(body["sha256"], fingerprints["sha256"])
        self.assertEqual(body["client_sha1"], fingerprints["client_sha1"])
        self.assertEqual(body["client_sha256"], fingerprints["client_sha256"])
        self.assertEqual(body["pem_url"], "/api/v1/config/ca-cert")
        self.assertNotEqual(body["sha1"], body["client_sha1"])

    def test_confirm_is_required(self):
        response = self.scope({"domains": SCOPE})
        self.assertEqual(response.status_code, 409, response.text)
        response = self.scope({"domains": SCOPE, "confirm": False})
        self.assertEqual(response.status_code, 409, response.text)

    def test_provided_mode_is_refused(self):
        settings.tls_mode = "provided"
        response = self.scope({"domains": SCOPE, "confirm": True})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertIn("WELC_TLS_MODE=auto", response.json()["detail"])

    def test_enrolled_computers_block_reissue(self):
        self.execute("INSERT INTO computers (hostname) VALUES ('PC1')")
        response = self.scope({"domains": SCOPE, "confirm": True})
        self.assertEqual(response.status_code, 409, response.text)
        self.assertIn("no devices enrolled", response.json()["detail"])

    def test_domains_are_validated(self):
        for domains in ([], ["192.0.2.10"], ["bad_name"], "collector.example.lan", [1]):
            with self.subTest(domains=domains):
                response = self.scope({"domains": domains, "confirm": True})
                self.assertEqual(response.status_code, 400, response.text)
        response = self.scope({"domains": ["192.0.2.10"], "confirm": True})
        self.assertIn("DNS-only", response.json()["detail"])

    def test_scope_must_cover_the_server_dns_names(self):
        response = self.scope({"domains": ["collector.example.lan"], "confirm": True})
        self.assertEqual(response.status_code, 400, response.text)
        detail = response.json()["detail"]
        self.assertIn("eventhorizon", detail)
        self.assertIn("localhost", detail)
        # Nothing was replaced.
        self.assertIsNone(self.tls()["ca"]["constraints"])

    def test_reissue_succeeds_with_no_computers_and_returns_the_new_ca(self):
        before = self.tls()
        response = self.scope({"domains": SCOPE, "confirm": True})
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "ok")
        self.assertFalse(body["restart_required"])
        self.assertEqual(body["ca"]["constraints"], SCOPE)
        self.assertTrue(body["ca"]["split"])
        self.assertNotEqual(body["ca"]["sha256"], before["ca"]["sha256"])
        self.assertNotEqual(body["ca"]["client_sha1"], before["ca"]["client_sha1"])
        after = self.tls()
        self.assertEqual(after["ca"]["constraints"], SCOPE)
        self.assertTrue(after["server"]["constrained"])
        self.assertNotEqual(after["server"]["sha256"], before["server"]["sha256"])
        server = x509.load_pem_x509_certificate(tlsutil.cert_paths()["cert"].read_bytes())
        ca = x509.load_pem_x509_certificate(tlsutil.cert_paths()["ca"].read_bytes())
        self.assertEqual(server.issuer, ca.subject)

    def test_reissue_reports_restart_required_when_web_tls_cannot_be_swapped(self):
        settings.web_tls = True  # no registered listener in the test client
        response = self.scope({"domains": SCOPE, "confirm": True})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["restart_required"])


if __name__ == "__main__":
    unittest.main()
