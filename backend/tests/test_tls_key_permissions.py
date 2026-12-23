"""Private key permissions: the CA key is owner-only; the server key is OpenWEC-readable.

OpenWEC shares the certificate directory and needs only ca.pem and the server
key. The CA key signs every server and client certificate, so no other
account may read it.
"""
import os
import stat
import tempfile
import unittest
from pathlib import Path

from app import tlsutil
from app.config import settings


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


class KeyPermissionsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls._saved = {name: getattr(settings, name) for name in ("cert_dir", "tls_mode")}
        settings.cert_dir = cls._tmp.name
        settings.tls_mode = "auto"
        tlsutil.ensure_certs()  # generates the CA and server certificate once
        cls.paths = tlsutil.cert_paths()

    @classmethod
    def tearDownClass(cls):
        for name, value in cls._saved.items():
            setattr(settings, name, value)
        cls._tmp.cleanup()

    def test_new_ca_key_is_owner_only(self):
        self.assertEqual(mode(self.paths["ca_key"]), 0o600)

    def test_new_client_ca_key_is_owner_only(self):
        self.assertEqual(mode(self.paths["client_ca_key"]), 0o600)

    def test_server_key_stays_readable_for_openwec_group(self):
        self.assertEqual(mode(self.paths["key"]), 0o640)

    def test_group_readable_ca_key_is_tightened_on_the_next_pass(self):
        os.chmod(self.paths["ca_key"], 0o640)  # what earlier releases wrote
        tlsutil.ensure_certs()
        self.assertEqual(mode(self.paths["ca_key"]), 0o600)
        os.chmod(self.paths["client_ca_key"], 0o640)
        tlsutil.ensure_certs()
        self.assertEqual(mode(self.paths["client_ca_key"]), 0o600)
        self.assertEqual(mode(self.paths["key"]), 0o640)

    def test_no_temporary_key_files_left_behind(self):
        leftovers = [p.name for p in Path(self._tmp.name).iterdir() if p.name.endswith(".tmp")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
