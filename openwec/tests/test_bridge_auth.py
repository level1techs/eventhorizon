"""The bridge carries the collector's ingest token on every request.

With BRIDGE_AUTH_TOKEN set (compose passes WELC_INGEST_TOKEN), the startup
heartbeat and every event batch go out with ``Authorization: Bearer
<token>``; without it, no Authorization header is sent.  A collector that
rejects the token is reported with the fix, never with the token itself.
"""
from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path

from fakes import BridgeTestCase, owec_line

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bridge  # noqa: E402

TOKEN = "ingest-token-for-bridge-tests-0123456789"


class TokenConfigTest(unittest.TestCase):
    def test_the_token_comes_from_the_environment_trimmed(self):
        self.assertEqual(bridge.Config.from_env({"BRIDGE_AUTH_TOKEN": f"  {TOKEN}\n"}).auth_token, TOKEN)
        self.assertEqual(bridge.Config.from_env({}).auth_token, "")


class TokenHeaderTest(BridgeTestCase):
    async def deliver_one(self, **config):
        await self.start_bridge(**config)
        _, writer = await self.connect()
        await self.send(writer, owec_line(record_id=1))
        self.assertTrue(await self.wait_for(lambda: self.collector.delivered()))
        return self.collector.requests

    async def test_every_request_carries_the_token(self):
        requests = await self.deliver_one(auth_token=TOKEN)
        self.assertTrue(requests[0].heartbeat)
        self.assertEqual({request.headers.get("Authorization") for request in requests}, {f"Bearer {TOKEN}"})

    async def test_without_a_token_no_authorization_header_is_sent(self):
        requests = await self.deliver_one()
        self.assertEqual({request.headers.get("Authorization") for request in requests}, {None})

    async def test_a_rejected_token_is_reported_without_the_token(self):
        def responder(request):
            if request.headers.get("Authorization") != "Bearer the-collectors-token":
                return 401, {}, {"detail": "Invalid or missing ingest token"}
            return self.collector.accept(request)

        self.collector.responder = responder
        with self.assertLogs("bridge", level="ERROR") as logs:
            await self.start_bridge(wait=False, auth_token=TOKEN)
            await asyncio.sleep(0.3)
            self.assertFalse(self.bridge.listening.is_set())  # never acknowledges events it cannot deliver
        text = "\n".join(logs.output)
        self.assertIn("rejected the ingest token", text)
        self.assertIn("BRIDGE_AUTH_TOKEN", text)
        self.assertNotIn(TOKEN, text)


if __name__ == "__main__":
    unittest.main()
