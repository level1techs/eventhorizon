"""Ingest bodies are bounded while reading, and gzip bodies while inflating."""
import asyncio
import gzip
import tempfile
import unittest
import zlib
from pathlib import Path

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import bodylimit, database
from app.config import settings
from app.database import init_db
from app.main import app

LIMIT = 4096


class GunzipTest(unittest.TestCase):
    def test_round_trip_and_concatenated_members(self):
        self.assertEqual(bodylimit.gunzip(gzip.compress(b"abc"), LIMIT), b"abc")
        two = gzip.compress(b"abc") + gzip.compress(b"def")
        self.assertEqual(bodylimit.gunzip(two, LIMIT), b"abcdef")

    def test_bomb_stops_at_the_limit(self):
        bomb = gzip.compress(b"\0" * (20 * 1024 * 1024))  # about 20 KiB on the wire
        with self.assertRaises(bodylimit.BodyTooLarge):
            bodylimit.gunzip(bomb, LIMIT)
        exact = gzip.compress(b"x" * LIMIT)
        self.assertEqual(len(bodylimit.gunzip(exact, LIMIT)), LIMIT)
        with self.assertRaises(bodylimit.BodyTooLarge):
            bodylimit.gunzip(gzip.compress(b"x" * (LIMIT + 1)), LIMIT)

    def test_many_tiny_members_are_refused_quickly(self):
        import time

        fragmented = gzip.compress(b"") * 400_000  # ~8 MiB of empty members
        started = time.monotonic()
        with self.assertRaises(ValueError):
            bodylimit.gunzip(fragmented, 8 * 1024 * 1024)
        self.assertLess(time.monotonic() - started, 1.0)
        three = gzip.compress(b"a") + gzip.compress(b"b") + gzip.compress(b"c")
        self.assertEqual(bodylimit.gunzip(three, LIMIT), b"abc")

    def test_malformed_input(self):
        with self.assertRaises(ValueError):
            bodylimit.gunzip(gzip.compress(b"x" * 1000)[:-12], LIMIT)  # truncated
        with self.assertRaises((ValueError, zlib.error)):
            bodylimit.gunzip(b"not gzip at all", LIMIT)


class IngestLimitHttpTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {n: getattr(settings, n) for n in ("auth_mode", "ingest_token")}
        self._limit = bodylimit.MAX_BATCH_BYTES
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        settings.ingest_token = ""
        bodylimit.MAX_BATCH_BYTES = LIMIT
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        bodylimit.MAX_BATCH_BYTES = self._limit
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def test_oversized_ingest_body_is_413(self):
        big = b'{"events": [' + b'{"message": "' + b"x" * (LIMIT * 2) + b'"}]}'
        response = self.client.post("/api/v1/events/ingest", content=big,
                                    headers={"content-type": "application/json"})
        self.assertEqual(response.status_code, 413)

    def test_chunked_oversized_body_is_413(self):
        def chunks():
            for _ in range(LIMIT // 512 + 4):
                yield b"x" * 512

        response = self.client.post("/api/v1/events/ingest", content=chunks())
        self.assertEqual(response.status_code, 413)

    def test_small_ingest_body_still_works(self):
        response = self.client.post("/api/v1/events/ingest",
                                    json={"heartbeat": True, "source_computer": "PC-1"})
        self.assertEqual(response.status_code, 200)

    def test_bulk_gzip_bomb_is_413_and_valid_gzip_works(self):
        headers = {"content-encoding": "gzip", "content-type": "application/x-ndjson"}
        bomb = gzip.compress(b"\n" * (20 * 1024 * 1024))
        response = self.client.post("/api/v1/events/_bulk", content=bomb, headers=headers)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.json()["status"], 413)
        ok = self.client.post("/api/v1/events/_bulk", content=gzip.compress(b""), headers=headers)
        self.assertEqual(ok.status_code, 200)
        bad = self.client.post("/api/v1/events/_bulk", content=b"not gzip", headers=headers)
        self.assertEqual(bad.status_code, 400)


if __name__ == "__main__":
    unittest.main()
