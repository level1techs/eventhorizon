"""OpenWEC's file set: copies in <cert dir>/openwec/, published with a generation.

OpenWEC mounts only that directory, so the CA private key never exists in its
container.  The directory must never be replaced (a bind mount pins it), the
top-level files must stay exactly as a previous build expects (rollback), and
`generation` must change exactly when the copies do.
"""
import asyncio
import hashlib
import shutil
import ssl
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import rsa

from app import endpoint, tlsutil
from app.config import settings

FIELDS = ("cert_dir", "tls_mode", "public_url", "wef_hostname", "hostname", "tls_extra_sans")
PUBLISHED = ("ca.pem", "client-ca.pem", "server-cert.pem", "server-key.pem", "wef-hostname")


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def top_level_snapshot(cert_dir: Path) -> dict:
    """Name -> (mode, size, mtime, inode) for the files directly in cert_dir."""
    return {
        p.name: (mode(p), p.stat().st_size, p.stat().st_mtime_ns, p.stat().st_ino)
        for p in cert_dir.iterdir()
        if p.is_file()
    }


class _CertDirTest(unittest.TestCase):
    """A fresh certificate directory per test, from a CA issued once."""

    @classmethod
    def setUpClass(cls):
        # The RSA-4096 CA is slow to generate: issue it once, copy it per test.
        cls._saved = {name: getattr(settings, name) for name in FIELDS}
        cls._template = tempfile.TemporaryDirectory()
        settings.cert_dir = cls._template.name
        settings.tls_mode = "auto"
        settings.public_url = "https://collector.example.lan"
        settings.wef_hostname = ""
        settings.hostname = "eventhorizon"
        settings.tls_extra_sans = ""
        endpoint.publish_wef_hostname(endpoint.validate_at_startup())
        tlsutil.ensure_certs()

    @classmethod
    def tearDownClass(cls):
        for name, value in cls._saved.items():
            setattr(settings, name, value)
        cls._template.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cert_dir = Path(self.tmp.name)
        for source in Path(self._template.name).iterdir():
            shutil.copy2(source, self.cert_dir / source.name)  # keeps the modes
        settings.cert_dir = self.tmp.name
        settings.public_url = "https://collector.example.lan"
        settings.wef_hostname = ""
        self.target = self.cert_dir / "openwec"

    def tearDown(self):
        settings.cert_dir = self._template.name
        self.tmp.cleanup()


class PublishTest(_CertDirTest):
    def publish(self):
        return tlsutil.publish_openwec_files()

    def test_copies_exactly_what_openwec_needs(self):
        result = self.publish()
        self.assertTrue(result["changed"])
        self.assertEqual(sorted(p.name for p in self.target.iterdir()), sorted(PUBLISHED + ("generation",)))
        for name in PUBLISHED:
            self.assertEqual((self.target / name).read_bytes(), (self.cert_dir / name).read_bytes(), name)
        self.assertFalse((self.target / "ca-key.pem").exists())
        self.assertEqual(mode(self.target / "server-key.pem"), 0o640)
        for name in ("ca.pem", "client-ca.pem", "server-cert.pem", "wef-hostname", "generation"):
            self.assertEqual(mode(self.target / name), 0o644, name)
        self.assertEqual(mode(self.target), 0o755)
        self.assertEqual((self.target / "generation").read_text().strip(), result["generation"])

    def test_generation_is_written_last(self):
        written = []
        real_write = tlsutil._write

        def record(path, *args, **kwargs):
            written.append(Path(path).name)
            return real_write(path, *args, **kwargs)

        with mock.patch.object(tlsutil, "_write", side_effect=record):
            self.publish()
        self.assertEqual(written[-1], "generation")
        self.assertEqual(sorted(written[:-1]), sorted(PUBLISHED))

    def test_unchanged_sources_write_nothing(self):
        first = self.publish()
        with mock.patch.object(tlsutil, "_write") as write:
            second = self.publish()
        write.assert_not_called()
        self.assertFalse(second["changed"])
        self.assertEqual(second["generation"], first["generation"])

    def test_a_renewed_certificate_changes_the_generation(self):
        first = self.publish()
        tlsutil.RENEW_BEFORE_DAYS, saved = 400, tlsutil.RENEW_BEFORE_DAYS
        try:
            self.assertTrue(tlsutil.ensure_certs()["server_generated"])
        finally:
            tlsutil.RENEW_BEFORE_DAYS = saved
        second = self.publish()
        self.assertTrue(second["changed"])
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertEqual(
            (self.target / "server-cert.pem").read_bytes(), (self.cert_dir / "server-cert.pem").read_bytes()
        )

    def test_openwec_gets_the_client_ca_for_client_verification(self):
        self.publish()
        self.assertEqual(
            (self.target / "client-ca.pem").read_bytes(),
            (self.cert_dir / "client-ca.pem").read_bytes(),
        )
        self.assertNotEqual(
            (self.target / "client-ca.pem").read_bytes(),
            (self.target / "ca.pem").read_bytes(),
        )
        self.assertFalse((self.target / "client-ca-key.pem").exists())

    def test_legacy_single_ca_is_published_under_the_client_ca_name(self):
        (self.cert_dir / "client-ca.pem").unlink()
        (self.cert_dir / "client-ca-key.pem").unlink()
        self.publish()
        self.assertEqual(
            (self.target / "client-ca.pem").read_bytes(),
            (self.target / "ca.pem").read_bytes(),
        )

    def test_a_new_wef_host_changes_the_generation(self):
        first = self.publish()
        settings.wef_hostname = "wef.example.lan"
        endpoint.publish_wef_hostname(endpoint.validate_at_startup())
        tlsutil.ensure_certs()  # the new host is also a required SAN
        second = self.publish()
        self.assertNotEqual(second["generation"], first["generation"])
        self.assertEqual((self.target / "wef-hostname").read_text(), "wef.example.lan\n")

    def test_the_directory_is_created_once_and_never_replaced(self):
        # Docker creates a missing bind source as an empty root-owned directory.
        self.target.mkdir(mode=0o700)
        inode = self.target.stat().st_ino
        self.publish()
        settings.wef_hostname = "wef.example.lan"
        endpoint.publish_wef_hostname(endpoint.validate_at_startup())
        self.publish()
        self.assertEqual(self.target.stat().st_ino, inode)
        self.assertEqual(mode(self.target), 0o700)  # an existing directory is left as it is

    def test_top_level_files_and_modes_are_untouched(self):
        before = top_level_snapshot(self.cert_dir)
        self.publish()
        self.publish()
        self.assertEqual(top_level_snapshot(self.cert_dir), before)
        self.assertEqual(before["server-key.pem"][0], 0o640)
        self.assertEqual(before["ca-key.pem"][0], 0o600)

    def test_a_mismatched_pair_is_not_published(self):
        self.publish()
        before = {p.name: p.read_bytes() for p in self.target.iterdir()}
        foreign_key = tlsutil._pem_key(rsa.generate_private_key(public_exponent=65537, key_size=2048))
        (self.cert_dir / "server-key.pem").write_bytes(foreign_key)  # half-done manual replacement
        with self.assertLogs("app.tlsutil", level="WARNING") as logs:
            result = self.publish()
        self.assertFalse(result["changed"])
        self.assertIn("does not match", result["error"])
        self.assertIn("OpenWEC keeps its current files", "\n".join(logs.output))
        self.assertEqual({p.name: p.read_bytes() for p in self.target.iterdir()}, before)

    def test_a_removed_wef_host_is_removed_from_the_copy(self):
        first = self.publish()
        settings.public_url = ""
        endpoint.publish_wef_hostname(endpoint.validate_at_startup())
        second = self.publish()
        self.assertFalse((self.target / "wef-hostname").exists())
        self.assertNotEqual(second["generation"], first["generation"])

    def test_the_generation_covers_every_published_byte(self):
        result = self.publish()
        digest = hashlib.sha256()
        for name in PUBLISHED:
            data = (self.target / name).read_bytes()
            digest.update(name.encode() + b"\0" + str(len(data)).encode() + b"\0" + data + b"\0")
        self.assertEqual(result["generation"], digest.hexdigest())

    def test_a_file_where_the_directory_should_be_is_reported(self):
        self.target.write_text("not a directory")
        with self.assertLogs("app.tlsutil", level="ERROR"):
            result = self.publish()
        self.assertTrue(result["error"])
        self.assertFalse(result["changed"])

    def test_the_daily_pass_publishes(self):
        result = tlsutil.certificate_pass()
        self.assertTrue((self.target / "generation").is_file())
        self.assertEqual(result["openwec"]["error"], "")
        self.assertEqual(result["bridge"]["error"], "")


class BridgeCaTest(_CertDirTest):
    """The bridge gets the CA certificate, and nothing else, in <cert dir>/bridge/."""

    def test_copies_only_the_ca_certificate(self):
        result = tlsutil.publish_bridge_ca()
        bridge_dir = self.cert_dir / "bridge"
        self.assertTrue(result["changed"])
        self.assertEqual([p.name for p in bridge_dir.iterdir()], ["ca.pem"])
        self.assertEqual((bridge_dir / "ca.pem").read_bytes(), (self.cert_dir / "ca.pem").read_bytes())
        self.assertEqual(mode(bridge_dir / "ca.pem"), 0o644)
        with mock.patch.object(tlsutil, "_write") as write:
            self.assertFalse(tlsutil.publish_bridge_ca()["changed"])
        write.assert_not_called()

    def test_an_existing_directory_is_kept(self):
        bridge_dir = self.cert_dir / "bridge"
        bridge_dir.mkdir()
        inode = bridge_dir.stat().st_ino
        tlsutil.publish_bridge_ca()
        self.assertEqual(bridge_dir.stat().st_ino, inode)

    def test_the_bridge_can_verify_the_collector_with_it(self):
        """The bridge connects to the compose service and checks WELC_HOSTNAME."""
        tlsutil.publish_bridge_ca()
        paths = tlsutil.cert_paths()
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(paths["cert"], paths["key"])
        client = ssl.create_default_context(cafile=self.cert_dir / "bridge" / "ca.pem")

        async def handshake(name):
            async def handle(reader, writer):
                writer.close()

            listener = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=server)
            port = listener.sockets[0].getsockname()[1]
            try:
                _, writer = await asyncio.open_connection(
                    "127.0.0.1", port, ssl=client, server_hostname=name
                )
                writer.close()
            finally:
                listener.close()

        asyncio.run(handshake(settings.hostname))  # "eventhorizon" by default
        with self.assertRaises(ssl.SSLCertVerificationError):
            asyncio.run(handshake("not-the-collector"))


if __name__ == "__main__":
    unittest.main()
