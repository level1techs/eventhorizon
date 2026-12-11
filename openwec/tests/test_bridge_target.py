"""The bridge's target follows the collector's listener, and HTTPS is verified.

With WELC_WEB_TLS on, the collector serves HTTPS only; the old fixed
http://eventhorizon:8000 target could never connect, and with retry in place
that would be a silent, total stop of native WEF.
"""
from __future__ import annotations

import asyncio
import importlib.util
import sys
import unittest
from pathlib import Path

from fakes import BridgeTestCase, FakeCollector, issue_tls_material, owec_line

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bridge  # noqa: E402

INGEST = "/api/v1/events/ingest"
HAVE_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


class TargetUrlTest(unittest.TestCase):
    def target(self, **env):
        return bridge.Config.from_env(env).target_url

    def test_follows_the_collector_listener(self):
        cases = [
            ({}, "http://eventhorizon:8000"),
            ({"WELC_PORT": "9000"}, "http://eventhorizon:9000"),
            ({"WELC_WEB_TLS": "true"}, "https://eventhorizon:8000"),
            ({"WELC_WEB_TLS": "ON", "WELC_PORT": "8443"}, "https://eventhorizon:8443"),
            ({"WELC_WEB_TLS": "false"}, "http://eventhorizon:8000"),
            ({"WELC_WEB_TLS": "0"}, "http://eventhorizon:8000"),
        ]
        for env, base in cases:
            with self.subTest(env=env):
                self.assertEqual(self.target(**env), base + INGEST)

    def test_an_explicit_url_wins(self):
        url = "https://collector.example.lan:9443" + INGEST
        self.assertEqual(self.target(BRIDGE_TARGET_URL=url, WELC_WEB_TLS="false"), url)

    def test_a_bad_port_is_refused(self):
        with self.assertRaisesRegex(ValueError, "WELC_PORT"):
            self.target(WELC_PORT="eighty")

    def test_tls_settings_come_from_the_environment(self):
        config = bridge.Config.from_env(
            {"BRIDGE_CA_FILE": "/elsewhere/ca.pem", "BRIDGE_TLS_SERVER_NAME": "collector01"}
        )
        self.assertEqual((config.ca_file, config.tls_server_name), ("/elsewhere/ca.pem", "collector01"))
        self.assertEqual(bridge.Config.from_env({}).ca_file, "/certs/ca.pem")


@unittest.skipUnless(HAVE_CRYPTOGRAPHY, "cryptography is not installed")
class HttpsTest(BridgeTestCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.collector.close()
        self.ca_path, context = issue_tls_material(Path(self.tmp.name) / "tls")
        self.collector = FakeCollector(ssl_context=context)
        self.ca_file = Path(self.tmp.name) / "bridge" / "ca.pem"
        self.ca_file.parent.mkdir()

    async def test_delivers_over_https_verified_against_the_ca(self):
        self.ca_file.write_bytes(self.ca_path.read_bytes())
        await self.start_bridge(ca_file=str(self.ca_file), tls_server_name="eventhorizon")
        _, writer = await self.connect()
        await self.send(writer, owec_line(record_id=1))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1]))

    async def test_an_untrusted_certificate_holds_until_the_right_ca_appears(self):
        other_ca, _ = issue_tls_material(Path(self.tmp.name) / "other")
        self.ca_file.write_bytes(other_ca.read_bytes())
        with self.assertLogs("bridge", level="ERROR") as logs:
            await self.start_bridge(wait=False, ca_file=str(self.ca_file), tls_server_name="eventhorizon")
            await asyncio.sleep(0.3)
            self.assertFalse(self.bridge.listening.is_set())
        self.assertIn("BRIDGE_CA_FILE", "\n".join(logs.output))
        self.ca_file.write_bytes(self.ca_path.read_bytes())  # the CA is re-read after a failure
        await asyncio.wait_for(self.bridge.listening.wait(), 5)
        _, writer = await self.connect()
        await self.send(writer, owec_line(record_id=2))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [2]))

    async def test_the_certificate_must_name_the_collector(self):
        self.ca_file.write_bytes(self.ca_path.read_bytes())
        with self.assertLogs("bridge", level="ERROR") as logs:
            await self.start_bridge(wait=False, ca_file=str(self.ca_file), tls_server_name="someone-else")
            await asyncio.sleep(0.3)
            self.assertFalse(self.bridge.listening.is_set())
        self.assertIn("someone-else", "\n".join(logs.output))

    async def test_a_missing_ca_file_holds_the_bridge(self):
        with self.assertLogs("bridge", level="ERROR") as logs:
            await self.start_bridge(wait=False, ca_file=str(self.ca_file), tls_server_name="eventhorizon")
            await asyncio.sleep(0.3)
            self.assertFalse(self.bridge.listening.is_set())
        self.assertIn("cannot load the collector CA", "\n".join(logs.output))
        self.ca_file.write_bytes(self.ca_path.read_bytes())
        await asyncio.wait_for(self.bridge.listening.wait(), 5)


if __name__ == "__main__":
    unittest.main()
