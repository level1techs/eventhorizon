"""The WEF host reaches OpenWEC from the collector, not from OpenWEC's own guessing.

The collector validates WELC_PUBLIC_URL / WELC_WEF_HOSTNAME and writes the
effective WEF host to <cert dir>/wef-hostname; openwec/entrypoint.sh renders it
into OpenWEC's configuration and refuses to start without a valid value.
"""
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from app import endpoint
from app.config import settings

ENTRYPOINT = Path(__file__).resolve().parents[2] / "openwec" / "entrypoint.sh"
TEMPLATE_TEXT = '[[collectors]]\nhostname = "__WEF_HOSTNAME__"\nlisten_port = 5986\n'


class PublishWefHostnameTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {n: getattr(settings, n) for n in ("cert_dir", "public_url", "wef_hostname")}
        settings.cert_dir = self.tmp.name
        self.path = Path(self.tmp.name) / endpoint.WEF_HOSTNAME_FILE

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(settings, name, value)
        self.tmp.cleanup()

    def publish(self, public_url, wef_hostname=""):
        settings.public_url, settings.wef_hostname = public_url, wef_hostname
        return endpoint.publish_wef_hostname(endpoint.validate_at_startup())

    def test_writes_the_validated_wef_host(self):
        self.assertEqual(self.publish("https://Collector.Example.lan"), self.path)
        self.assertEqual(self.path.read_text(encoding="ascii"), "collector.example.lan\n")
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o644)
        self.publish("https://collector.example.lan", "WEF.Example.lan")
        self.assertEqual(self.path.read_text(encoding="ascii"), "wef.example.lan\n")

    def test_removes_the_file_when_no_address_is_configured(self):
        self.publish("http://192.0.2.10:8000")
        self.assertTrue(self.path.exists())
        self.assertIsNone(self.publish(""))
        self.assertFalse(self.path.exists())

    def test_unwritable_directory_is_reported_not_fatal(self):
        settings.cert_dir = str(Path(self.tmp.name) / "file-not-dir")
        Path(settings.cert_dir).write_text("x")
        settings.public_url = "http://192.0.2.10:8000"
        self.assertIsNone(endpoint.publish_wef_hostname(endpoint.validate_at_startup()))


@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class OpenwecEntrypointTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.template = root / "openwec.conf.toml.template"
        self.template.write_text(TEMPLATE_TEXT)
        self.rendered = root / "openwec.conf.toml"
        self.hostname_file = root / "wef-hostname"

    def tearDown(self):
        self.tmp.cleanup()

    def run_entrypoint(self, content=None):
        if content is not None:
            self.hostname_file.write_text(content)
        env = dict(
            os.environ,
            WEF_HOSTNAME_FILE=str(self.hostname_file),
            OPENWEC_TEMPLATE=str(self.template),
            OPENWEC_CONFIG=str(self.rendered),
            OPENWEC_RENDER_ONLY="1",
        )
        return subprocess.run(["bash", str(ENTRYPOINT)], env=env, capture_output=True, text=True)

    def test_renders_the_host_the_collector_wrote(self):
        for content, host in (("wef.example.lan\n", "wef.example.lan"), ("192.0.2.10\r\n", "192.0.2.10")):
            result = self.run_entrypoint(content)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f'hostname = "{host}"', self.rendered.read_text())

    def test_refuses_to_start_without_the_file(self):
        result = self.run_entrypoint()
        self.assertEqual(result.returncode, 1)
        self.assertIn("WELC_PUBLIC_URL", result.stderr)
        result = self.run_entrypoint("")
        self.assertEqual(result.returncode, 1)

    def test_refuses_anything_the_collector_would_not_write(self):
        for content in ("Bad_Host", "wef.example.lan:5986", "a b", "x|y", "$(id)", '"; x="'):
            with self.subTest(content=content):
                if self.rendered.exists():
                    self.rendered.unlink()
                result = self.run_entrypoint(content + "\n")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertFalse(self.rendered.exists())

    def test_ignores_the_old_environment_variables(self):
        env_result = subprocess.run(
            ["bash", str(ENTRYPOINT)],
            env=dict(
                os.environ,
                WEF_HOSTNAME_FILE=str(self.hostname_file),
                OPENWEC_TEMPLATE=str(self.template),
                OPENWEC_CONFIG=str(self.rendered),
                OPENWEC_RENDER_ONLY="1",
                WELC_WEF_HOSTNAME="guessed.example",
                WELC_PUBLIC_URL="https://guessed.example",
                WELC_HOSTNAME="guessed",
            ),
            capture_output=True,
            text=True,
        )
        self.assertEqual(env_result.returncode, 1)
        self.assertFalse(self.rendered.exists())


if __name__ == "__main__":
    unittest.main()
