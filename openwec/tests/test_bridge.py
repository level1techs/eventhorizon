"""Delivery tests for the TCP-to-HTTP bridge.

OpenWEC acknowledges events to the Windows client once its TCP write to the
bridge completes, so every line the bridge reads must reach the collector or
the quarantine file: never a silent drop.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import sys
import time
import unittest
from pathlib import Path

from fakes import BridgeTestCase, owec_line

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bridge  # noqa: E402

BRIDGE_PY = Path(__file__).resolve().parent.parent / "bridge.py"
BODYLIMIT_PY = Path(__file__).resolve().parents[2] / "backend" / "app" / "bodylimit.py"


def collector_batch_limit() -> int:
    """MAX_BATCH_BYTES from the collector, so the invariant cannot drift."""
    text = BODYLIMIT_PY.read_text(encoding="utf-8")
    match = re.search(r"^MAX_BATCH_BYTES = (\d+) \* (\d+) \* (\d+)", text, flags=re.M)
    return int(match.group(1)) * int(match.group(2)) * int(match.group(3))


class ConfigTests(unittest.TestCase):
    def test_defaults_keep_little_acknowledged_data_in_memory(self):
        config = bridge.Config.from_env({})
        self.assertEqual(config.max_queue, 2 * config.batch_size)
        self.assertEqual(config.max_line_bytes, 1024 * 1024)
        self.assertEqual(bridge.Config.from_env({"BRIDGE_BATCH_SIZE": "10"}).max_queue, 20)

    def test_the_request_timeout_is_generous(self):
        # A retried batch that had been stored is stored again: no dedup.
        self.assertEqual(bridge.Config.from_env({}).request_timeout, 60.0)
        self.assertEqual(bridge.Config.from_env({"BRIDGE_REQUEST_TIMEOUT": "90"}).request_timeout, 90.0)

    def test_invalid_values_are_refused_by_name(self):
        with self.assertRaisesRegex(ValueError, "BRIDGE_BATCH_SIZE"):
            bridge.Config.from_env({"BRIDGE_BATCH_SIZE": "lots"})
        with self.assertRaisesRegex(ValueError, "BRIDGE_MAX_QUEUE"):
            bridge.Config.from_env({"BRIDGE_MAX_QUEUE": "0"})


class BackoffTests(unittest.TestCase):
    def make(self):
        return bridge.EventBridge(bridge.Config(backoff_min=1.0, backoff_max=60.0))

    def test_backoff_doubles_with_jitter_up_to_the_cap(self):
        b = self.make()
        for attempt in range(1, 10):
            ceiling = min(60.0, 2.0 ** (attempt - 1))
            delay = b._backoff()
            self.assertGreaterEqual(delay, ceiling / 2)
            self.assertLessEqual(delay, ceiling)

    def test_retry_after_is_used_up_to_the_cap(self):
        b = self.make()
        self.assertEqual(b._backoff(retry_after=5.0), 5.0)
        self.assertEqual(b._backoff(retry_after=500.0), 60.0)

    def test_a_days_long_outage_keeps_the_backoff_bounded(self):
        b = self.make()
        b._attempt = 5000  # about three and a half days of retries at the cap
        self.assertLessEqual(b._backoff(), 60.0)


class ClassifyTests(unittest.TestCase):
    def test_every_status_has_a_class(self):
        expected = {
            200: bridge.OK, 204: bridge.OK,
            301: bridge.CONFIG, 307: bridge.CONFIG,
            400: bridge.CONFIG, 401: bridge.CONFIG, 403: bridge.CONFIG, 404: bridge.CONFIG,
            405: bridge.CONFIG, 415: bridge.CONFIG, 422: bridge.CONFIG,
            413: bridge.SPLIT,
            429: bridge.TRANSIENT, 502: bridge.TRANSIENT, 503: bridge.TRANSIENT, 504: bridge.TRANSIENT,
            500: bridge.SERVER, 501: bridge.SERVER, 507: bridge.SERVER,
        }
        for status, kind in expected.items():
            self.assertEqual(bridge.classify_status(status), kind, status)
        classes = {bridge.OK, bridge.SPLIT, bridge.TRANSIENT, bridge.CONFIG, bridge.SERVER}
        for status in range(100, 700):
            self.assertIn(bridge.classify_status(status), classes)


class ShapeTests(BridgeTestCase):
    async def test_events_are_posted_as_a_list_with_record_id_and_observer(self):
        await self.start_bridge()
        _, writer = await self.connect()
        await self.send(writer, owec_line(record_id=4711, host="PC-7.example.lan"))
        self.assertTrue(await self.wait_for(lambda: self.collector.delivered()))
        request = self.collector.event_requests()[0]
        self.assertIsInstance(request.json, list)  # even for a single event
        event = request.json[0]
        self.assertEqual(event["record_id"], 4711)
        self.assertEqual(event["source_computer"], "PC-7.example.lan")
        self.assertEqual(event["observer"], "pc-7.example.lan")
        # The answer carries no "duplicates": that counts as none.
        self.assertTrue(await self.wait_for(lambda: self.bridge.stats.delivered == 1))
        self.assertEqual(self.bridge.stats.duplicates, 0)

    async def test_flat_lines_are_transformed_not_passed_through(self):
        await self.start_bridge()
        _, writer = await self.connect()
        spoof = {"source_computer": "DC01", "channel": "Security", "event_id": 4624}
        await self.send(writer, json.dumps(spoof).encode() + b"\n")
        self.assertTrue(await self.wait_for(lambda: self.collector.delivered()))
        event = self.collector.delivered()[0]
        self.assertEqual(event["source_computer"], "unknown")
        self.assertEqual(json.loads(event["raw_json"]), spoof)


class OutageTests(BridgeTestCase):
    async def test_collector_outage_blocks_the_reader_instead_of_dropping(self):
        outage_until = time.monotonic() + 0.8

        def responder(request):
            if not request.heartbeat and time.monotonic() < outage_until:
                return 503, {}, {"detail": "busy"}
            return self.collector.accept(request)

        self.collector.responder = responder
        await self.start_bridge(batch_size=2, max_queue=4, max_line_bytes=4096)
        _, writer = await self.connect()
        writer.write(b"".join(owec_line(record_id=i) for i in range(300)))
        drain = asyncio.create_task(writer.drain())
        await asyncio.sleep(0.4)
        # Queue (4) + batch in flight (2): the reader stopped pulling lines.
        self.assertLessEqual(self.bridge.stats.received, 8)
        self.assertTrue(await self.wait_for(lambda: len(self.collector.delivered()) == 300, 15))
        self.assertEqual(self.record_ids(), list(range(300)))  # in order, exactly once
        self.assertEqual(self.quarantined(), [])
        await drain

    async def test_retry_after_is_honoured(self):
        answers = []

        def responder(request):
            if request.heartbeat:
                return self.collector.accept(request)
            answers.append(time.monotonic())
            if len(answers) == 1:
                return 503, {"Retry-After": "1"}, {"detail": "busy"}
            return self.collector.accept(request)

        self.collector.responder = responder
        await self.start_bridge(backoff_max=5.0)
        _, writer = await self.connect()
        await self.send(writer, owec_line(record_id=1))
        self.assertTrue(await self.wait_for(lambda: len(answers) >= 2, 5))
        self.assertGreaterEqual(answers[1] - answers[0], 0.9)
        self.assertEqual(self.record_ids(), [1])

    async def test_storage_errors_back_off_and_name_the_cause(self):
        answers = []

        def responder(request):
            if request.heartbeat:
                return self.collector.accept(request)
            answers.append(time.monotonic())
            if len(answers) == 1:
                return 503, {"Retry-After": "1"}, {"detail": "the disk is full", "code": "storage_full"}
            return self.collector.accept(request)

        self.collector.responder = responder
        with self.assertLogs("bridge", level="WARNING") as logs:
            await self.start_bridge(backoff_max=5.0)
            _, writer = await self.connect()
            await self.send(writer, owec_line(record_id=1))
            self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1], 5))
        self.assertGreaterEqual(answers[1] - answers[0], 0.9)
        self.assertIn("HTTP 503 (storage_full)", "\n".join(logs.output))
        self.assertEqual(self.quarantined(), [])

    async def test_configuration_errors_hold_the_batch_and_log_once(self):
        for status in (401, 403, 404, 307):
            with self.subTest(status=status):
                self.collector.requests.clear()
                failures = []

                def responder(request, status=status):
                    if not request.heartbeat and len(failures) < 3:
                        failures.append(status)
                        return status, {}, {"detail": "no"}
                    return self.collector.accept(request)

                self.collector.responder = responder
                with self.assertLogs("bridge", level="ERROR") as logs:
                    await self.start_bridge()
                    _, writer = await self.connect()
                    await self.send(writer, owec_line(record_id=status))
                    self.assertTrue(await self.wait_for(lambda: self.record_ids() == [status]))
                    await self.stop_bridge()
                errors = [line for line in logs.output if f"HTTP {status}" in line]
                self.assertEqual(len(errors), 1, logs.output)  # not one per attempt
                if status == 401:
                    self.assertIn("WELC_INGEST_TOKEN", errors[0])
                self.assertEqual(self.quarantined(), [])


class ClassificationTests(BridgeTestCase):
    async def test_413_splits_the_batch_until_events_fit(self):
        def responder(request):
            if len(request.events) > 1:
                return 413, {}, {"detail": "too large"}
            return self.collector.accept(request)

        self.collector.responder = responder
        await self.start_bridge(batch_size=4, batch_interval=0.3, max_queue=8)
        _, writer = await self.connect()
        await self.send(writer, b"".join(owec_line(record_id=i) for i in range(4)))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [0, 1, 2, 3]))
        self.assertEqual(self.quarantined(), [])

    async def test_a_single_event_the_collector_refuses_as_too_large_is_quarantined(self):
        def responder(request):
            if request.heartbeat:
                return self.collector.accept(request)
            if request.events[0]["record_id"] == 1:
                return 413, {}, {"detail": "too large"}
            return self.collector.accept(request)

        self.collector.responder = responder
        await self.start_bridge()
        _, writer = await self.connect()
        await self.send(writer, owec_line(record_id=1) + owec_line(record_id=2))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [2]))
        [record] = self.quarantined()
        self.assertIn("413", record["reason"])
        self.assertEqual(json.loads(record["line"])["System"]["EventRecordID"], 1)

    async def test_server_errors_bisect_and_quarantine_only_the_poison_event(self):
        def responder(request):
            if any(event.get("event_id") == 666 for event in request.events):
                return 500, {}, {"detail": "Ingest failed"}
            return self.collector.accept(request)

        self.collector.responder = responder
        await self.start_bridge(batch_size=4, batch_interval=0.3, max_queue=8)
        _, writer = await self.connect()
        lines = [owec_line(record_id=i, event_id=666 if i == 3 else 4624) for i in range(1, 5)]
        await self.send(writer, b"".join(lines))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1, 2, 4], 10))
        await self.send(writer, owec_line(record_id=5))  # the queue moves on
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1, 2, 4, 5]))
        [record] = self.quarantined()
        self.assertIn("HTTP 500", record["reason"])
        self.assertEqual(json.loads(record["line"])["System"]["EventRecordID"], 3)

    async def test_items_rejected_in_a_2xx_answer_are_quarantined(self):
        def responder(request):
            if request.heartbeat:
                return self.collector.accept(request)
            return 200, {}, {
                "status": "ok", "inserted": 1, "duplicates": 1,
                "rejected": [{"index": 1, "reason": "event_id out of range"}],
            }

        self.collector.responder = responder
        await self.start_bridge(batch_size=3, batch_interval=0.3)
        _, writer = await self.connect()
        await self.send(writer, b"".join(owec_line(record_id=i) for i in (10, 11, 12)))
        self.assertTrue(await self.wait_for(lambda: self.quarantined()))
        [record] = self.quarantined()
        self.assertEqual(record["reason"], "rejected by the collector: event_id out of range")
        self.assertEqual(json.loads(record["line"])["System"]["EventRecordID"], 11)
        self.assertEqual(
            (self.bridge.stats.delivered, self.bridge.stats.rejected, self.bridge.stats.duplicates),
            (2, 1, 1),
        )


class LineTests(BridgeTestCase):
    async def test_unreadable_lines_are_quarantined_and_the_connection_survives(self):
        await self.start_bridge()
        _, writer = await self.connect()
        junk = b"\xff\xfe not utf-8\n" + b"[1, 2]\n" + b'{"a": NaN}\n' + b"not json\n"
        await self.send(writer, junk + owec_line(record_id=7))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [7]))
        await self.send(writer, owec_line(record_id=8))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [7, 8]))
        reasons = [record["reason"] for record in self.quarantined()]
        self.assertEqual(len(reasons), 4, reasons)
        self.assertIn("not UTF-8", reasons[0])
        self.assertIn("not a JSON object", reasons[1])
        self.assertIn("non-finite", reasons[2])
        self.assertIn("not JSON", reasons[3])
        self.assertIn("line_base64", self.quarantined()[0])

    async def test_line_larger_than_512kb_is_delivered(self):
        await self.start_bridge()
        _, writer = await self.connect()
        line = owec_line(record_id=1, message="A" * 600_000)
        self.assertGreater(len(line), 512_000)
        await self.send(writer, line + owec_line(record_id=2))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1, 2]))

    async def test_oversized_line_is_dropped_and_the_connection_survives(self):
        await self.start_bridge(max_line_bytes=4096)
        _, writer = await self.connect()
        with self.assertLogs("bridge", level="WARNING") as logs:
            await self.send(writer, b"X" * 10_000 + b"\n" + owec_line(record_id=1))
            self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1]))
        self.assertIn("10000 bytes exceeds the 4096-byte limit", "\n".join(logs.output))
        await self.send(writer, owec_line(record_id=2))
        self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1, 2]))

    async def test_oversized_line_split_across_writes_is_dropped_whole(self):
        await self.start_bridge(max_line_bytes=4096)
        _, writer = await self.connect()
        big = b'{"pad": "' + b"x" * 9050 + b'"}'
        with self.assertLogs("bridge", level="WARNING") as logs:
            await self.send(writer, big[:6000])
            await asyncio.sleep(0.2)
            await self.send(writer, big[6000:] + b"\n" + owec_line(record_id=1))
            self.assertTrue(await self.wait_for(lambda: self.record_ids() == [1]))
        self.assertIn(f"{len(big)} bytes exceeds", "\n".join(logs.output))
        self.assertEqual(self.quarantined(), [])  # no tail read back as a broken line

    def test_largest_accepted_line_fits_under_the_collector_limit(self):
        limit = bridge.Config().max_line_bytes
        backslash_quote = chr(92) + chr(34)  # each takes two bytes in JSON, twice that re-escaped
        for where in ("message", "event_data"):
            with self.subTest(where=where):
                event = json.loads(owec_line(record_id=1))
                if where == "event_data":
                    del event["RenderingInfo"]
                base = len(json.dumps(event)) + 32
                filler = backslash_quote * ((limit - base) // 4)
                if where == "message":
                    event["RenderingInfo"]["Message"] = filler
                else:
                    event["EventData"] = {"Blob": filler}
                line = json.dumps(event).encode()
                self.assertLessEqual(len(line), limit)
                self.assertGreater(len(line), limit - 64)
                body = bridge.batch_body([bridge.encode_event(line)])
                self.assertLess(len(body), collector_batch_limit())


class BatchingTests(BridgeTestCase):
    async def test_batch_deadline_counts_from_the_first_event(self):
        await self.start_bridge(batch_size=10, batch_interval=0.3, max_queue=20)
        _, writer = await self.connect()
        started = time.monotonic()
        for i in range(8):
            await self.send(writer, owec_line(record_id=i))
            await asyncio.sleep(0.1)
        self.assertTrue(await self.wait_for(lambda: self.collector.event_requests()))
        first = self.collector.event_requests()[0]
        self.assertLess(first.at - started, 0.6)

    async def test_one_connection_for_many_batches(self):
        await self.start_bridge()
        _, writer = await self.connect()
        for i in range(3):
            await self.send(writer, owec_line(record_id=i))
            self.assertTrue(await self.wait_for(lambda i=i: len(self.record_ids()) == i + 1))
        self.assertEqual(self.collector.connections, 1)


class StartupTests(BridgeTestCase):
    async def test_listens_only_after_the_collector_accepts_a_heartbeat(self):
        allowed = []

        def responder(request):
            if not allowed:
                return 401, {}, {"detail": "Invalid or missing ingest token"}
            return self.collector.accept(request)

        self.collector.responder = responder
        with self.assertLogs("bridge", level="ERROR") as logs:
            await self.start_bridge(wait=False)
            await asyncio.sleep(0.3)
            self.assertFalse(self.bridge.listening.is_set())
            self.assertIsNone(self.bridge.server)
        self.assertEqual(self.collector.requests[0].json, {"heartbeat": True})
        self.assertIn("WELC_INGEST_TOKEN", "\n".join(logs.output))
        allowed.append(True)
        await asyncio.wait_for(self.bridge.listening.wait(), 5)

    async def test_startup_log_no_longer_claims_open_ingest(self):
        with self.assertLogs("bridge", level="INFO") as logs:
            await self.start_bridge()
        text = "\n".join(logs.output)
        self.assertNotIn("collector accepts unauthenticated ingest", text)
        self.assertIn("ingest token not set", text)
        self.assertIn("the collector accepted the bridge", text)


class ShutdownTests(BridgeTestCase):
    async def test_shutdown_delivers_what_was_read(self):
        def responder(request):
            if not request.heartbeat:
                time.sleep(0.05)
            return self.collector.accept(request)

        self.collector.responder = responder
        await self.start_bridge(batch_size=2, max_queue=4)
        _, writer = await self.connect()
        await self.send(writer, b"".join(owec_line(record_id=i) for i in range(20)))
        await asyncio.sleep(0.05)
        await self.stop_bridge()
        self.assertEqual(self.record_ids(), list(range(20)))
        self.assertEqual(self.quarantined(), [])

    async def test_shutdown_deadline_quarantines_what_was_not_delivered(self):
        def responder(request):
            if request.heartbeat:
                return self.collector.accept(request)
            return 503, {}, {"detail": "busy"}

        self.collector.responder = responder
        await self.start_bridge(batch_size=2, max_queue=4, drain_seconds=0.3)
        _, writer = await self.connect()
        await self.send(writer, b"".join(owec_line(record_id=i) for i in range(10)))
        self.assertTrue(await self.wait_for(lambda: self.bridge.stats.failed_attempts > 0))
        started = time.monotonic()
        await self.stop_bridge()
        self.assertLess(time.monotonic() - started, 3.0)
        records = self.quarantined()
        self.assertEqual(
            sorted(json.loads(r["line"])["System"]["EventRecordID"] for r in records), list(range(10))
        )
        self.assertTrue(all("shutdown deadline" in r["reason"] for r in records))

    async def test_a_dead_task_ends_the_run_with_an_error(self):
        async def broken():
            raise RuntimeError("boom")

        bridge_obj = bridge.EventBridge(self.make_config())
        bridge_obj.process = broken
        with self.assertRaises(bridge.BridgeFailure):
            await asyncio.wait_for(bridge_obj.run(asyncio.Event()), 5)


class SummaryTests(BridgeTestCase):
    async def test_a_periodic_summary_line_is_logged(self):
        with self.assertLogs("bridge", level="INFO") as logs:
            await self.start_bridge(summary_interval=0.1)
            _, writer = await self.connect()
            await self.send(writer, owec_line(record_id=1))
            self.assertTrue(await self.wait_for(
                lambda: any("summary: received=1 delivered=1" in line for line in logs.output)
            ))


class ProcessTests(BridgeTestCase):
    """The real entry point: exit codes and signal handling."""

    def env(self, **extra):
        env = dict(os.environ)
        env.update(
            BRIDGE_TARGET_URL=self.collector.url,
            BRIDGE_LISTEN_HOST="127.0.0.1",
            BRIDGE_QUARANTINE_FILE=str(self.quarantine_file),
            BRIDGE_BATCH_INTERVAL="0.05",
        )
        env.update(extra)
        return env

    async def spawn(self, **extra):
        return await asyncio.create_subprocess_exec(
            sys.executable, str(BRIDGE_PY), env=self.env(**extra),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE,
        )

    async def test_exits_non_zero_when_it_cannot_listen(self):
        busy = socket.socket()
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        self.addCleanup(busy.close)
        proc = await self.spawn(BRIDGE_LISTEN_PORT=str(busy.getsockname()[1]))
        try:
            code = await asyncio.wait_for(proc.wait(), 15)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        stderr = (await proc.stderr.read()).decode()
        self.assertEqual(code, 1, stderr)
        self.assertIn("cannot listen", stderr)

    async def test_sigterm_drains_and_exits_cleanly(self):
        proc = await self.spawn(BRIDGE_LISTEN_PORT="0")
        try:
            port = None
            while port is None:
                line = (await asyncio.wait_for(proc.stderr.readline(), 15)).decode()
                self.assertTrue(line, "the bridge exited before listening")
                match = re.search(r"listening for OpenWEC on 127\.0\.0\.1:(\d+)", line)
                if match:
                    port = int(match.group(1))
            _, writer = await asyncio.open_connection("127.0.0.1", port)
            self.writers.append(writer)
            await self.send(writer, b"".join(owec_line(record_id=i) for i in range(5)))
            await asyncio.sleep(0.1)
            proc.terminate()
            code = await asyncio.wait_for(proc.wait(), 15)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        self.assertEqual(code, 0)
        self.assertEqual(self.record_ids(), list(range(5)))


if __name__ == "__main__":
    unittest.main()
