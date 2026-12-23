"""Tests for per-machine WEF client certificate issuance.

Run in the application image (the CA lives at /certs):

    docker run --rm \
      -v "$PWD/backend/tests:/tests:ro" \
      -v "$PWD/certs:/certs:ro" \
      -e WELC_CERT_DIR=/certs \
      --entrypoint python3 \
      eventhorizon-eventhorizon -m unittest discover -s /tests -v
"""
import base64
import shutil
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app import tlsutil, wefcert
from app.config import settings


class IssueClientCertTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hostname = "desk-abc.example.lan"
        cls.result = wefcert.issue_client_cert(cls.hostname)
        cls.pfx = base64.b64decode(cls.result["pfx_b64"])
        cls.key, cls.cert, cls.chain = pkcs12.load_key_and_certificates(
            cls.pfx, cls.result["password"].encode("utf-8")
        )
        cls.ca = x509.load_pem_x509_certificate(
            tlsutil.cert_paths()["client_ca"].read_bytes()
        )
        cls.server_ca = x509.load_pem_x509_certificate(
            tlsutil.cert_paths()["ca"].read_bytes()
        )

    def test_return_shape(self):
        self.assertEqual(
            set(self.result),
            {
                "pfx_b64",
                "password",
                "thumbprint_sha1",
                "subject",
                "not_after",
                "ca_sha1",
                "ca_sha256",
                "hostname",
            },
        )
        self.assertEqual(self.result["hostname"], self.hostname)

    def test_pfx_requires_the_returned_password(self):
        with self.assertRaises(ValueError):
            pkcs12.load_key_and_certificates(self.pfx, b"wrong-password")

    def test_password_is_24_alphanumeric_characters(self):
        password = self.result["password"]
        self.assertEqual(len(password), 24)
        self.assertTrue(password.isalnum())

    def test_subject_and_san(self):
        cn = self.cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
        self.assertEqual(cn, self.hostname)
        san = self.cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(
            [name.lower() for name in san.get_values_for_type(x509.DNSName)],
            ["desk-abc.example.lan", "desk-abc"],
        )

    def test_basic_constraints_are_ca_false(self):
        extension = self.cert.extensions.get_extension_for_class(
            x509.BasicConstraints
        )
        self.assertTrue(extension.critical)
        self.assertFalse(extension.value.ca)

    def test_key_usage(self):
        usage = self.cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(usage.digital_signature)
        self.assertTrue(usage.key_encipherment)
        self.assertFalse(usage.key_cert_sign)
        self.assertFalse(usage.crl_sign)

    def test_extended_key_usage_is_client_auth(self):
        usage = self.cert.extensions.get_extension_for_class(
            x509.ExtendedKeyUsage
        ).value
        self.assertEqual(list(usage), [ExtendedKeyUsageOID.CLIENT_AUTH])

    def test_issued_by_the_collector_ca(self):
        self.assertEqual(self.cert.issuer, self.ca.subject)
        self.assertIsNotNone(self.chain)
        self.assertEqual(self.chain[0].subject, self.ca.subject)
        # Signature actually verifies against the CA public key.
        self.ca.public_key().verify(
            self.cert.signature,
            self.cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            self.cert.signature_hash_algorithm,
        )

    def test_validity_is_825_days(self):
        days = (
            self.cert.not_valid_after_utc - self.cert.not_valid_before_utc
        ).days
        self.assertEqual(days, wefcert.CLIENT_VALIDITY_DAYS)

    def test_thumbprints(self):
        expected = self.cert.fingerprint(hashes.SHA1()).hex().upper()
        self.assertEqual(self.result["thumbprint_sha1"], expected)
        self.assertNotIn(":", self.result["thumbprint_sha1"])
        fingerprints = wefcert.ca_fingerprints()
        self.assertEqual(self.result["ca_sha1"], fingerprints["client_sha1"])
        self.assertEqual(self.result["ca_sha1"], self.ca.fingerprint(hashes.SHA1()).hex().upper())
        self.assertEqual(len(self.result["ca_sha1"]), 40)
        self.assertIn(":", self.result["ca_sha256"])
        self.assertEqual(
            self.result["ca_sha256"].replace(":", ""),
            self.ca.fingerprint(hashes.SHA256()).hex().upper(),
        )
        # ca_fingerprints reports both CAs; the server pin is a different CA.
        self.assertEqual(
            fingerprints["sha1"], self.server_ca.fingerprint(hashes.SHA1()).hex().upper()
        )
        self.assertNotEqual(fingerprints["client_sha1"], fingerprints["sha1"])

    def test_client_cert_issuer_is_the_client_ca_not_the_server_ca(self):
        self.assertEqual(self.cert.issuer, self.ca.subject)
        self.assertNotEqual(self.cert.issuer, self.server_ca.subject)
        self.assertNotEqual(self.ca.subject, self.server_ca.subject)

    def test_server_certificate_is_issued_by_the_server_ca(self):
        server = x509.load_pem_x509_certificate(tlsutil.cert_paths()["cert"].read_bytes())
        self.assertEqual(server.issuer, self.server_ca.subject)
        self.assertNotEqual(server.issuer, self.ca.subject)

    def test_not_after_is_iso8601_with_timezone(self):
        parsed = datetime.fromisoformat(self.result["not_after"])
        self.assertIsNotNone(parsed.tzinfo)

    def test_serials_are_random_and_not_from_ca_srl(self):
        srl = tlsutil.cert_paths()["ca"].parent / "ca.srl"
        before = srl.stat().st_mtime_ns if srl.exists() else None

        other = wefcert.issue_client_cert(self.hostname)
        _, other_cert, _ = pkcs12.load_key_and_certificates(
            base64.b64decode(other["pfx_b64"]), other["password"].encode("utf-8")
        )

        self.assertNotEqual(self.cert.serial_number, other_cert.serial_number)
        self.assertGreater(self.cert.serial_number, 0)
        self.assertLessEqual(self.cert.serial_number.bit_length(), 128)

        after = srl.stat().st_mtime_ns if srl.exists() else None
        self.assertEqual(before, after, "issuance must not touch ca.srl")

    def test_single_label_hostname_has_one_san(self):
        hostname = "singlehost"
        result = wefcert.issue_client_cert(hostname)
        _, cert, _ = pkcs12.load_key_and_certificates(
            base64.b64decode(result["pfx_b64"]), result["password"].encode("utf-8")
        )
        san = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        self.assertEqual(
            [name.lower() for name in san.get_values_for_type(x509.DNSName)],
            [hostname],
        )

    def test_empty_hostname_is_rejected(self):
        with self.assertRaises(ValueError):
            wefcert.issue_client_cert("")


class LegacySingleCaTest(unittest.TestCase):
    """A certificate directory without client-ca.pem keeps the old one-CA behaviour."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in ("cert_dir", "tls_mode")}
        source = tlsutil.cert_paths()
        self.cert_dir = Path(self.tmp.name)
        for key in ("ca", "ca_key", "cert", "key"):
            shutil.copy2(source[key], self.cert_dir / source[key].name)
        # Remove the client CA files from the copied set (they are created in
        # the source directory by the CI setup or a prior test).
        for name in ("client-ca.pem", "client-ca-key.pem"):
            (self.cert_dir / name).unlink(missing_ok=True)
        settings.cert_dir = self.tmp.name
        settings.tls_mode = "auto"

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(settings, name, value)
        self.tmp.cleanup()

    def test_client_certs_are_signed_by_the_single_server_ca_and_legacy_is_logged(self):
        with self.assertLogs("app.tlsutil", level="WARNING") as logs:
            info = tlsutil.ensure_certs()
        self.assertFalse(info["split"])
        self.assertIn("legacy single-CA", "\n".join(logs.output))
        self.assertIn("unconstrained", "\n".join(logs.output))
        server_ca = x509.load_pem_x509_certificate(
            tlsutil.cert_paths()["ca"].read_bytes()
        )
        result = wefcert.issue_client_cert("legacy.example.lan")
        _, cert, chain = pkcs12.load_key_and_certificates(
            base64.b64decode(result["pfx_b64"]), result["password"].encode("utf-8")
        )
        self.assertEqual(cert.issuer, server_ca.subject)
        self.assertEqual(chain[0].subject, server_ca.subject)
        fingerprints = wefcert.ca_fingerprints()
        self.assertEqual(fingerprints["client_sha1"], fingerprints["sha1"])
        self.assertEqual(fingerprints["client_sha256"], fingerprints["sha256"])
        self.assertEqual(result["ca_sha1"], fingerprints["sha1"])


if __name__ == "__main__":
    unittest.main()
