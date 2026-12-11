"""TLS lifecycle: names from the configured address, renewal, read-only status,
and a launcher that issues certificates before serving HTTPS."""
import asyncio
import shutil
import ssl
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID

from app import launch, tlsutil
from app.config import settings

FIELDS = ("cert_dir", "tls_mode", "public_url", "wef_hostname", "hostname", "tls_extra_sans", "web_tls")


class _TempCertDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in FIELDS}
        self._renew = tlsutil.RENEW_BEFORE_DAYS
        self._validity = tlsutil.SERVER_VALIDITY_DAYS
        tlsutil._LISTENER.update(context=None, cert=None, key=None, loaded=None)
        settings.cert_dir = self.tmp.name
        settings.tls_mode = "auto"
        settings.public_url = ""
        settings.wef_hostname = ""
        settings.hostname = "eventhorizon"
        settings.tls_extra_sans = ""
        settings.web_tls = False
        tlsutil._STATUS_CACHE.update(key=None, value=None)

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(settings, name, value)
        tlsutil.RENEW_BEFORE_DAYS = self._renew
        tlsutil.SERVER_VALIDITY_DAYS = self._validity
        tlsutil._STATUS_CACHE.update(key=None, value=None)
        tlsutil._LISTENER.update(context=None, cert=None, key=None, loaded=None)
        self.tmp.cleanup()

    def server_cert(self):
        return x509.load_pem_x509_certificate(tlsutil.cert_paths()["cert"].read_bytes())


class CertificateNamesTest(_TempCertDir):
    def test_names_come_from_the_configured_address(self):
        settings.public_url = "https://Collector.Example.lan"
        settings.wef_hostname = "wef.example.lan"
        settings.tls_extra_sans = "old-name.lan, 192.0.2.77"
        expected = [
            "DNS:collector.example.lan", "DNS:wef.example.lan", "DNS:eventhorizon",
            "DNS:localhost", "IP:127.0.0.1", "DNS:old-name.lan", "IP:192.0.2.77",
        ]
        self.assertEqual(tlsutil._required_san_strings(), expected)
        tlsutil.ensure_certs()
        cert = self.server_cert()
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        self.assertEqual(cn, "collector.example.lan")
        self.assertEqual(sorted(tlsutil._san_strings(cert)), sorted(expected))

    def test_without_an_address_the_cn_is_the_hostname_and_no_container_ips(self):
        tlsutil.ensure_certs()
        cert = self.server_cert()
        self.assertEqual(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value, "eventhorizon")
        self.assertEqual(sorted(tlsutil._san_strings(cert)), ["DNS:eventhorizon", "DNS:localhost", "IP:127.0.0.1"])

    def test_changing_the_public_url_reissues_the_server_certificate(self):
        tlsutil.ensure_certs()
        first = self.server_cert().serial_number
        settings.public_url = "http://192.0.2.10:8000"
        self.assertTrue(tlsutil.ensure_certs()["server_generated"])
        self.assertNotEqual(self.server_cert().serial_number, first)
        self.assertIn("IP:192.0.2.10", tlsutil._san_strings(self.server_cert()))


class RenewalTest(_TempCertDir):
    def test_renews_inside_the_window_only(self):
        tlsutil.ensure_certs()
        first = self.server_cert().serial_number
        self.assertFalse(tlsutil.ensure_certs()["server_generated"])
        self.assertEqual(tlsutil.server_expiry_warning(), "")
        tlsutil.RENEW_BEFORE_DAYS = 400  # a fresh 365-day certificate is now "expiring"
        self.assertIn("was not renewed", tlsutil.server_expiry_warning())
        self.assertTrue(tlsutil.ensure_certs()["server_generated"])
        self.assertNotEqual(self.server_cert().serial_number, first)


class ReadOnlyStatusTest(_TempCertDir):
    def test_status_never_creates_certificates(self):
        status = tlsutil.tls_status()
        self.assertFalse(status["enabled"])
        self.assertIn("restart", status["error"])
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])

    def test_status_reports_what_is_on_disk(self):
        tlsutil.ensure_certs()
        status = tlsutil.tls_status()
        self.assertTrue(status["enabled"])
        self.assertIn("not_after", status["server"])
        tlsutil.cert_paths()["cert"].unlink()
        tlsutil._STATUS_CACHE.update(key=None, value=None)
        self.assertFalse(tlsutil.tls_status()["enabled"])
        self.assertFalse(tlsutil.cert_paths()["cert"].exists())

    def test_off_mode(self):
        settings.tls_mode = "off"
        self.assertEqual(tlsutil.tls_status(), {"enabled": False, "mode": "off"})


class LauncherTest(_TempCertDir):
    def test_https_listener_is_hardened_and_certificates_exist_first(self):
        settings.web_tls = True
        config = launch.build_config()
        self.assertTrue(tlsutil.cert_paths()["cert"].is_file())
        self.assertIsInstance(config.ssl, ssl.SSLContext)
        self.assertEqual(config.ssl.minimum_version, ssl.TLSVersion.TLSv1_2)
        tls12 = {c["name"] for c in config.ssl.get_ciphers() if c["protocol"] == "TLSv1.2"}
        self.assertTrue(tls12)
        self.assertLessEqual(tls12, launch.ALLOWED_TLS12_CIPHERS)
        self.assertFalse(any("CBC" in n or n.endswith("-SHA") for n in tls12))

    def test_refuses_plain_http_when_tls_is_requested_but_unavailable(self):
        settings.web_tls = True
        settings.tls_mode = "off"
        with self.assertRaises(launch.LaunchError):
            launch.build_config()
        settings.tls_mode = "provided"  # promised files that do not exist
        with self.assertRaises(launch.LaunchError):
            launch.build_config()

    def test_plain_http_when_tls_is_off(self):
        config = launch.build_config()
        self.assertIsNone(config.ssl)

    def test_forwarded_headers_are_trusted_from_loopback_by_default(self):
        self.assertEqual(launch.build_config().forwarded_allow_ips, "127.0.0.1")
        saved = settings.forwarded_allow_ips
        try:
            settings.forwarded_allow_ips = "172.16.0.0/12"
            self.assertEqual(launch.build_config().forwarded_allow_ips, "172.16.0.0/12")
        finally:
            settings.forwarded_allow_ips = saved

    def test_shutdown_waits_a_bounded_time_for_open_requests(self):
        self.assertEqual(launch.build_config().timeout_graceful_shutdown, launch.GRACEFUL_SHUTDOWN_SECONDS)

    def test_harden_rejects_a_weak_context(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.set_ciphers("TLSv1")
        with self.assertRaises(launch.LaunchError):
            launch.harden(ctx)


def served_fingerprint(server_context: ssl.SSLContext) -> str:
    """The SHA-256 of the certificate a listener using this context serves."""

    async def handshake():
        async def handle(reader, writer):
            writer.close()

        listener = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server_context)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        try:
            port = listener.sockets[0].getsockname()[1]
            _, writer = await asyncio.open_connection("127.0.0.1", port, ssl=client)
            der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
            writer.close()
        finally:
            listener.close()
        return der

    return tlsutil._fingerprint(x509.load_der_x509_certificate(asyncio.run(handshake())))


class DailyRenewalTest(_TempCertDir):
    def test_the_daily_pass_renews_and_the_listener_serves_the_new_certificate(self):
        settings.web_tls = True
        config = launch.build_config()
        before = served_fingerprint(config.ssl)
        self.assertEqual(before, tlsutil._fingerprint(self.server_cert()))
        tlsutil.RENEW_BEFORE_DAYS = 400  # the current certificate is now inside the window
        result = tlsutil.certificate_pass()
        self.assertTrue(result["renewed"])
        self.assertTrue(result["listener_reloaded"])
        after = served_fingerprint(config.ssl)  # the same context: no restart
        self.assertNotEqual(after, before)
        self.assertEqual(after, tlsutil._fingerprint(self.server_cert()))
        self.assertEqual(tlsutil.tls_status()["web_listener"]["sha256"], after)
        self.assertEqual(result["openwec"]["error"], "")

    def test_provided_mode_only_warns(self):
        tlsutil.ensure_certs()
        settings.tls_mode = "provided"
        serial = self.server_cert().serial_number
        tlsutil.RENEW_BEFORE_DAYS = 400
        with self.assertLogs("app.tlsutil", level="WARNING") as logs:
            result = tlsutil.certificate_pass()
        self.assertFalse(result["renewed"])
        self.assertEqual(self.server_cert().serial_number, serial)
        self.assertIn("WELC_TLS_MODE=provided", "\n".join(logs.output))

    def test_a_certificate_that_does_not_match_its_key_is_not_loaded(self):
        settings.web_tls = True
        config = launch.build_config()
        before = served_fingerprint(config.ssl)
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        settings.cert_dir = other.name
        tlsutil.ensure_certs()
        settings.cert_dir = self.tmp.name
        settings.tls_mode = "provided"  # an operator copies only the new certificate
        shutil.copyfile(Path(other.name) / "server-cert.pem", Path(self.tmp.name) / "server-cert.pem")
        with self.assertLogs("app.tlsutil", level="WARNING") as logs:
            result = tlsutil.certificate_pass()
        self.assertFalse(result["listener_reloaded"])
        self.assertEqual(served_fingerprint(config.ssl), before)
        self.assertIn("keeps its current certificate", "\n".join(logs.output))

    def test_expiry_is_reported_from_the_certificate_the_listener_serves(self):
        settings.web_tls = True
        tlsutil.SERVER_VALIDITY_DAYS = 10
        launch.build_config()  # the listener loads a 10-day certificate
        tlsutil.SERVER_VALIDITY_DAYS = 365
        self.assertTrue(tlsutil.ensure_certs()["server_generated"])  # renewed on disk only
        summary = tlsutil.expiry_summary()
        self.assertLessEqual(summary["server_days_left"], 10)
        self.assertGreater(summary["ca_days_left"], 3600)
        status = tlsutil.tls_status()
        self.assertGreaterEqual(status["server"]["days_left"], 360)
        self.assertLessEqual(status["web_listener"]["days_left"], 10)

    def test_days_left_are_reported(self):
        tlsutil.ensure_certs()
        status = tlsutil.tls_status()
        self.assertIn(status["server"]["days_left"], (364, 365))
        self.assertGreater(status["ca"]["days_left"], 3640)
        self.assertNotIn("web_listener", status)
        self.assertEqual(tlsutil.expiry_summary()["server_days_left"], status["server"]["days_left"])


if __name__ == "__main__":
    unittest.main()
