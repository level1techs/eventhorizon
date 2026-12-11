"""The live event stream, driven through its route.

GET /api/v1/events/stream is the Server-Sent Events feed the UI reads with
EventSource.  It opens with a ping, announces each request that stored rows
(after the commit, with the number of rows stored and their ids), sends
comment heartbeats while quiet, and ends the response of a subscriber it had
to drop, so the browser reconnects and refetches.

EventSource cannot send an Authorization header, so this route alone
accepts the admin credential in the query string (?token= or ?basic=).  Such
a credential authorizes the stream and nothing else, and it is removed from
the request before the access log can print it.

The stream never ends on its own, which a test client would wait for, so
these tests send requests straight to the ASGI app and read the response
one message at a time.
"""
import asyncio
import json
import unittest
import urllib.parse
from unittest import mock

import httpx
from uvicorn.protocols.utils import get_path_with_query_string

from app.config import settings
from app.main import app
from app.sse_manager import SSEManager, _Subscriber, sse_manager
from tests.api_case import (
    ADMIN_PASSWORD, ADMIN_TOKEN, ADMIN_USER, ApiCase, basic, basic_value, bearer, event,
    ndjson, winlogbeat_doc,
)

STREAM = "/api/v1/events/stream"
HOUSEKEEPING = {"source_computer": "lin1", "source_type": "linux_journald", "channel": "fstrim.service",
                "message": "trimmed", "fields": {"unit": "fstrim.service", "priority": "6"}}


def http_scope(path, query="", method="GET", headers=()):
    """A request scope as uvicorn builds it; the dict uvicorn also logs from."""
    return {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "root_path": "",
        "headers": [(b"host", b"testserver"), *headers],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }


class RawRequest:
    """One request to the ASGI app whose response is read message by message."""

    def __init__(self, path=STREAM, query="", method="GET", headers=()):
        self.scope = http_scope(path, query, method, headers)
        self.messages = asyncio.Queue()
        self.reading = asyncio.Event()
        self.reading.set()
        self.disconnected = asyncio.Event()
        self._sent_request = False
        self.task = None

    async def _receive(self):
        if not self._sent_request:
            self._sent_request = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await self.disconnected.wait()
        return {"type": "http.disconnect"}

    async def _send(self, message):
        await self.reading.wait()  # a client that stops reading holds the server here
        await self.messages.put(message)

    async def start(self):
        self.task = asyncio.create_task(app(self.scope, self._receive, self._send))
        message = await self.next()
        assert message["type"] == "http.response.start", message
        return message["status"], {k.decode("latin-1"): v.decode("latin-1") for k, v in message["headers"]}

    async def next(self, timeout=5.0):
        return await asyncio.wait_for(self.messages.get(), timeout)

    async def frame(self, timeout=5.0):
        message = await self.next(timeout)
        self.last = message
        return message["body"].decode("utf-8")

    async def finish(self):
        """Read the rest of a response that ends by itself; returns its body."""
        body = b""
        while True:
            message = await self.next()
            body += message.get("body", b"")
            if not message.get("more_body"):
                await asyncio.wait_for(self.task, 5)
                return body

    async def disconnect(self):
        self.disconnected.set()
        self.reading.set()
        await asyncio.wait_for(self.task, 5)


def data_of(frame):
    """The {type, data} envelope of one unnamed SSE event."""
    assert frame.startswith("data: ") and frame.endswith("\n\n"), frame
    return json.loads(frame[len("data: "):])


def api_client():
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


class _StreamCase(ApiCase):
    def setUp(self):
        super().setUp()
        self.addCleanup(self.assert_no_subscriber_left)

    def assert_no_subscriber_left(self):
        left = dict(sse_manager._subscribers)
        sse_manager._subscribers.clear()  # never leak a subscriber into another test
        self.assertEqual(left, {}, "a stream stayed subscribed after its request ended")


class StreamTest(_StreamCase):
    def test_subscribing_opens_an_event_stream_that_starts_with_a_ping(self):
        async def scenario():
            stream = RawRequest(headers=[(b"accept-encoding", b"gzip")])
            status, headers = await stream.start()
            first = data_of(await stream.frame())
            subscribed = len(sse_manager._subscribers)
            await stream.disconnect()
            return status, headers, first, subscribed

        status, headers, first, subscribed = asyncio.run(scenario())
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("text/event-stream"))
        self.assertEqual(headers["cache-control"], "no-cache")
        self.assertEqual(headers["x-accel-buffering"], "no")  # no proxy buffering
        self.assertNotIn("content-encoding", headers)  # never gzip-buffered
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(first["type"], "ping")
        self.assertIsInstance(first["data"]["ts"], float)
        self.assertEqual(subscribed, 1)
        # Disconnecting unsubscribed it (checked by assert_no_subscriber_left).

    def test_a_stored_batch_is_announced_with_its_count_and_ids(self):
        async def scenario():
            stream = RawRequest()
            await stream.start()
            await stream.frame()  # ping
            async with api_client() as client:
                response = await client.post("/api/v1/events/ingest", json=[
                    event(host="HOST-A", message="first"), event(message="second"), event(message="third")])
            announced = data_of(await stream.frame())
            await stream.disconnect()
            return response.json(), announced

        body, announced = asyncio.run(scenario())
        self.assertEqual(announced["type"], "event")
        data = announced["data"]
        self.assertEqual((data["count"], data["ids"]), (3, body["ids"]))
        self.assertEqual((data["id"], data["source_computer"], data["message"]),
                         (body["ids"][0], "HOST-A", "first"))

    def test_bulk_batches_are_announced_with_the_stored_documents_only(self):
        async def scenario():
            stream = RawRequest()
            await stream.start()
            await stream.frame()
            async with api_client() as client:
                response = await client.post(
                    "/api/v1/events/_bulk",
                    content=ndjson([winlogbeat_doc("one", host="WLB-1"), "[1, 2]", winlogbeat_doc("two")]),
                    headers={"content-type": "application/x-ndjson"})
            announced = data_of(await stream.frame())
            await stream.disconnect()
            return response.json(), announced

        body, announced = asyncio.run(scenario())
        stored = [int(item["index"]["_id"]) for item in body["items"] if item["index"]["status"] == 201]
        self.assertEqual(len(stored), 2)
        data = announced["data"]
        self.assertEqual((data["count"], data["ids"], data["source_computer"]), (2, stored, "WLB-1"))

    def test_requests_that_store_nothing_are_not_announced(self):
        async def scenario():
            stream = RawRequest()
            await stream.start()
            await stream.frame()
            async with api_client() as client:
                filtered = await client.post("/api/v1/events/ingest", json=[HOUSEKEEPING])
                rejected = await client.post("/api/v1/events/_bulk", content=ndjson(["[1, 2]"]),
                                             headers={"content-type": "application/x-ndjson"})
                stored = await client.post("/api/v1/events/ingest",
                                           json=[event(host="PC-STORED", message="kept")])
            announced = data_of(await stream.frame())
            await stream.disconnect()
            return filtered.json(), rejected.json(), stored.json(), announced

        filtered, rejected, stored, announced = asyncio.run(scenario())
        self.assertEqual(filtered["inserted"], 0)
        self.assertEqual(rejected["items"][0]["index"]["status"], 400)
        # Announcements waiting for a reader are merged, and the merged one
        # keeps the fields of the first.  Had the empty requests announced
        # anything, this would describe them or count more than one row.
        data = announced["data"]
        self.assertEqual((data["count"], data["ids"], data["source_computer"]),
                         (1, stored["ids"], "PC-STORED"))

    def test_announcements_come_after_the_commit(self):
        real_publish = sse_manager.publish
        seen = []

        async def watching_publish(event_type, data):
            # Another connection sees only committed rows.
            marks = ",".join("?" * len(data["ids"]))
            visible = self.scalar(f"SELECT COUNT(*) FROM events WHERE id IN ({marks})", data["ids"])
            seen.append((data["count"], len(data["ids"]), visible))
            await real_publish(event_type, data)

        with mock.patch.object(sse_manager, "publish", watching_publish):
            self.ingest([event(message="a"), event(message="b")])
            response = self.bulk(ndjson([winlogbeat_doc("c"), winlogbeat_doc("d"), winlogbeat_doc("e")]))
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(seen, [(2, 2, 2), (3, 3, 3)])

    def test_a_quiet_stream_sends_comment_heartbeats(self):
        async def scenario():
            with mock.patch.object(SSEManager, "HEARTBEAT_SECONDS", 0.05):
                stream = RawRequest()
                await stream.start()
                await stream.frame()
                heartbeat = await stream.frame()
                await stream.disconnect()
            return heartbeat

        heartbeat = asyncio.run(scenario())
        # A comment line keeps proxies from closing the connection and fires
        # no message event in the browser.
        self.assertTrue(heartbeat.startswith(": heartbeat "), heartbeat)
        self.assertTrue(heartbeat.endswith("\n\n"))

    def test_a_subscriber_that_stops_reading_has_its_response_ended(self):
        async def scenario():
            stream = RawRequest()
            await stream.start()
            await stream.frame()
            stream.reading.clear()
            await sse_manager.publish("finding", {"id": 0})
            await asyncio.sleep(0.05)  # the stream is now stuck sending that frame
            for n in range(1, 300):
                await sse_manager.publish("finding", {"id": n})
            dropped = len(sse_manager._subscribers) == 0
            stream.reading.set()
            body = await stream.finish()  # ends without the client disconnecting
            return dropped, body, stream.disconnected.is_set()

        dropped, body, client_disconnected = asyncio.run(scenario())
        self.assertTrue(dropped)
        self.assertFalse(client_disconnected)
        frames = [frame for frame in body.decode("utf-8").split("\n\n") if frame]
        self.assertLessEqual(len(frames), _Subscriber.MAX_QUEUED + 1)
        self.assertTrue(all(data_of(frame + "\n\n")["type"] == "finding" for frame in frames))


class StreamCredentialTest(_StreamCase):
    """Admin auth on, with both a token and a user/password configured."""

    def setUp(self):
        super().setUp()
        settings.auth_mode = "auto"
        settings.admin_token = ADMIN_TOKEN
        settings.admin_user, settings.admin_password = ADMIN_USER, ADMIN_PASSWORD

    def open_stream(self, query="", headers=()):
        async def scenario():
            stream = RawRequest(query=query, headers=headers)
            status, _headers = await stream.start()
            if status == 200:
                first = data_of(await stream.frame())["type"]
                await stream.disconnect()
            else:
                first = json.loads(await stream.finish())
            return status, first

        return asyncio.run(scenario())

    def test_the_stream_accepts_the_admin_credential_in_the_query(self):
        token = urllib.parse.urlencode({"token": ADMIN_TOKEN})
        self.assertEqual(self.open_stream(token), (200, "ping"))
        basic_query = urllib.parse.urlencode({"basic": basic_value(ADMIN_USER, ADMIN_PASSWORD)})
        self.assertEqual(self.open_stream(basic_query), (200, "ping"))
        header = [(b"authorization", f"Bearer {ADMIN_TOKEN}".encode())]
        self.assertEqual(self.open_stream(headers=header), (200, "ping"))

    def test_the_stream_still_requires_a_valid_credential(self):
        malformed = ("", "token=wrong-token", "token=", "basic=%21%21not-base64%21%21",
                     urllib.parse.urlencode({"basic": basic_value(ADMIN_USER, "wrong-password")}),
                     urllib.parse.urlencode({"basic": "bm8tY29sb24tYXQtYWxs"}))  # "no-colon-at-all"
        for query in malformed:
            with self.subTest(query=query):
                status, body = self.open_stream(query)
                self.assertEqual(status, 401)
                self.assertEqual(body["auth"], ["bearer", "basic"])

    def test_a_query_credential_authorizes_nothing_but_the_stream(self):
        self.insert_event(created_at="2020-01-01 00:00:00")
        token = {"token": ADMIN_TOKEN}
        basic_query = {"basic": basic_value(ADMIN_USER, ADMIN_PASSWORD)}
        requests = [
            ("GET", "/api/v1/config", token),
            ("GET", "/api/v1/events", token),
            ("GET", "/api/v1/stats", basic_query),
            ("GET", "/api/v1/events/stream/extra", token),
            ("POST", STREAM, token),
            ("DELETE", "/api/v1/events", {**token, "older_than_days": 1}),
        ]
        for method, path, params in requests:
            with self.subTest(method=method, path=path):
                response = self.client.request(method, path, params=params)
                self.assertEqual(response.status_code, 401, response.text)
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM events"), 1)
        # The same credentials in a header do authorize those routes.
        self.assertEqual(self.client.get("/api/v1/config", headers=bearer(ADMIN_TOKEN)).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/stats", headers=basic(ADMIN_USER, ADMIN_PASSWORD)).status_code, 200)

    def test_each_mode_accepts_only_its_own_query_scheme(self):
        token = urllib.parse.urlencode({"token": ADMIN_TOKEN})
        basic_query = urllib.parse.urlencode({"basic": basic_value(ADMIN_USER, ADMIN_PASSWORD)})
        settings.auth_mode = "bearer"
        self.assertEqual(self.open_stream(token)[0], 200)
        self.assertEqual(self.open_stream(basic_query), (401, {"detail": "Authentication required",
                                                               "auth": ["bearer"]}))
        settings.auth_mode = "basic"
        self.assertEqual(self.open_stream(basic_query)[0], 200)
        self.assertEqual(self.open_stream(token), (401, {"detail": "Authentication required",
                                                         "auth": ["basic"]}))

    def test_query_credentials_never_reach_the_access_log(self):
        basic_secret = basic_value(ADMIN_USER, ADMIN_PASSWORD)
        query = urllib.parse.urlencode({"page": "2", "token": ADMIN_TOKEN, "basic": basic_secret,
                                        "channel": "Security"})

        async def scenario():
            logged = {}
            stream = RawRequest(query=query)
            status, _ = await stream.start()
            await stream.frame()
            logged["stream", status] = get_path_with_query_string(stream.scope)
            await stream.disconnect()
            for path in ("/api/v1/events", "/api/v1/config"):  # refused, still scrubbed
                request = RawRequest(path=path, query=query)
                status, _ = await request.start()
                await request.finish()
                logged[path, status] = get_path_with_query_string(request.scope)
            return logged

        logged = asyncio.run(scenario())
        # uvicorn's access log prints exactly this path and query string.
        self.assertEqual(logged, {
            ("stream", 200): STREAM + "?page=2&channel=Security",
            ("/api/v1/events", 401): "/api/v1/events?page=2&channel=Security",
            ("/api/v1/config", 401): "/api/v1/config?page=2&channel=Security",
        })
        for line in logged.values():
            self.assertNotIn(ADMIN_TOKEN, line)
            self.assertNotIn(urllib.parse.quote(basic_secret, safe=""), line)


if __name__ == "__main__":
    unittest.main()
