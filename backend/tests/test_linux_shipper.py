"""The journald shipper holds events through outages and cannot be stopped by one entry.

It used to keep reading while the collector was down, keep only the newest
2,000 pending events and move the cursor past the ones it threw away. Now
every answer is classified: a wrong token holds; other failures back off and
never drop; a batch that keeps failing is split, which only narrows down the
entry that fails; an entry refused three times in a row is replaced by a
placeholder; an entry that keeps failing transiently is replaced only if a
content-free probe is accepted and the entry fails again right after.

These tests run the embedded shipper itself against a local HTTP server:
the delivery logic with a fake clock, and the whole loop in a subprocess
with a fake journalctl.
"""
import contextlib
import http.server
import importlib.util
import io
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from app.linux_helper import SHIPPER_PY

POISON = "poison entry"


def ok(events):
    return 200, {"inserted": len(events)}, {}


def always(status, headers=None):
    return lambda events: (status, {}, headers or {})


def has_poison(events):
    return any(event.get("message") == POISON for event in events)


def is_probe(event):
    return event.get("fields", {}).get("probe") == "true"


def refuse_poison(status):
    def respond(events):
        return (status, {}, {}) if has_poison(events) else ok(events)
    return respond


def sequence(answers):
    """Answer the first event posts from a list of (status, headers), then accept."""
    answers = list(answers)

    def respond(events):
        if answers:
            status, headers = answers.pop(0)
            return status, {}, headers
        return ok(events)
    return respond


class _Collector(http.server.BaseHTTPRequestHandler):
    respond = staticmethod(ok)
    reset = staticmethod(lambda events: False)

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        cls = type(self)
        if isinstance(body, dict) and body.get("heartbeat"):
            cls.heartbeats.append(body)
            return self._reply(200, {"heartbeat": True}, {})
        events = body.get("events", [])
        with cls.lock:
            cls.posts.append(events)
            if cls.reset(events):
                # Drop the connection with a TCP reset instead of answering.
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                self.connection.close()
                self.close_connection = True
                cls.answers.append(0)
                return
            status, reply, headers = cls.respond(events)
            cls.answers.append(status)
            if 200 <= status < 300:
                refused = {item["index"] for item in reply.get("rejected", [])}
                cls.accepted.extend(e for i, e in enumerate(events) if i not in refused)
        self._reply(status, reply, headers)

    def _reply(self, code, payload, headers):
        data = json.dumps(payload).encode()
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class _QuietServer(http.server.HTTPServer):
    def handle_error(self, request, client_address):
        pass


def _serve(respond):
    handler = type("Collector", (_Collector,), {
        "respond": staticmethod(respond), "posts": [], "answers": [], "accepted": [], "heartbeats": [],
        "lock": threading.Lock()})
    server = _QuietServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, handler


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class ShipperCase(unittest.TestCase):
    """Loads a fresh copy of the embedded shipper for every test."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = Path(self.tmp.name, "ship_journal.py")
        path.write_text(SHIPPER_PY)
        spec = importlib.util.spec_from_file_location("ship_journal_under_test", path)
        self.shipper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.shipper)
        self.servers = []
        self.clock = _Clock()
        self.log = io.StringIO()
        redirect = contextlib.redirect_stderr(self.log)
        redirect.__enter__()
        self.addCleanup(redirect.__exit__, None, None, None)

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.tmp.cleanup()

    def collector(self, respond):
        server, handler = _serve(respond)
        self.servers.append(server)
        self.shipper.COLLECTOR_URL = "http://127.0.0.1:%d/ingest" % server.server_address[1]
        return handler

    @staticmethod
    def event(index, poison=False):
        return {"message": POISON if poison else "m%d" % index,
                "timestamp": "2026-12-10T10:00:%02dZ" % index,
                "fields": {"unit": "test.service"}, "raw_json": "{}"}

    def sender(self, count, poison_at=None):
        saved = []
        sender = self.shipper.Sender(saved.append, clock=self.clock)
        sender.pending = [(self.event(i, poison=(i == poison_at)), "c%d" % i) for i in range(count)]
        return sender, saved

    def retry(self, sender):
        """Wait (on the fake clock) until the sender's retry time, then flush."""
        self.clock.now = max(self.clock.now, sender.retry_at) + 0.01
        sender.flush()

    def run_down(self, sender, limit=100):
        for _ in range(limit):
            if not sender.pending:
                return
            self.retry(sender)

    @staticmethod
    def solo_posts(handler, message):
        return [i for i, post in enumerate(handler.posts) if len(post) == 1 and post[0].get("message") == message]


class DeliverTest(ShipperCase):
    def test_a_413_splits_the_batch_and_keeps_the_order(self):
        handler = self.collector(lambda events: (413, {}, {}) if len(events) > 2 else ok(events))
        items = [(self.event(i), "c%d" % i) for i in range(5)]
        self.assertEqual(self.shipper.deliver(items)[0], 5)
        self.assertEqual([e["message"] for e in handler.accepted], ["m0", "m1", "m2", "m3", "m4"])

    def test_a_single_oversized_event_is_shortened_and_marked(self):
        limit = self.shipper.MAX_MESSAGE + 100
        handler = self.collector(
            lambda events: (413, {}, {}) if any(len(e["message"]) > limit for e in events) else ok(events))
        big = [({"message": "x" * 200000, "raw_json": "{...}"}, "c1")]
        self.assertEqual(self.shipper.deliver(big)[0], 1)
        (event,) = handler.accepted
        self.assertTrue(event["truncated"])
        self.assertEqual(event["original_message_length"], 200000)
        self.assertTrue(event["message"].endswith("[truncated by the shipper]"))
        self.assertEqual(event["raw_json"], "")

    def test_an_event_refused_even_shortened_is_not_dropped_by_deliver(self):
        self.collector(always(413))
        done, status, _retry_after, _detail = self.shipper.deliver([(self.event(1), "c1")])
        self.assertEqual((done, status), (0, 413))

    def test_statuses_are_classified(self):
        classify = self.shipper.classify
        for status in (401, 403):
            self.assertEqual(classify(status), "auth")
        for status in (0, 301, 408, 429, 502, 503, 504, 505, 507, 599):
            self.assertEqual(classify(status), "transient")
        for status in (400, 404, 405, 409, 413, 422, 451, 500, 501):
            self.assertEqual(classify(status), "refused")


class SenderTest(ShipperCase):
    def test_one_refused_entry_is_replaced_by_a_placeholder_and_the_rest_ship(self):
        handler = self.collector(refuse_poison(422))
        sender, saved = self.sender(8, poison_at=3)
        self.run_down(sender)
        self.assertEqual(sender.pending, [])
        messages = [e["message"] for e in handler.accepted]
        self.assertEqual(messages[:3], ["m0", "m1", "m2"])
        self.assertTrue(messages[3].startswith("Journal entry not delivered: the collector refused it (HTTP 422)"))
        self.assertEqual(messages[4:], ["m4", "m5", "m6", "m7"])
        stand_in = handler.accepted[3]["fields"]
        self.assertEqual(stand_in["placeholder"], "true")
        self.assertNotIn("poison", stand_in)
        self.assertEqual((stand_in["cursor"], stand_in["http_status"], stand_in["unit"]), ("c3", "422", "test.service"))
        self.assertEqual(stand_in["size"], str(len(json.dumps(self.event(3, poison=True)).encode())))
        self.assertEqual(handler.accepted[3]["timestamp"], "2026-12-10T10:00:03Z")
        self.assertNotIn(POISON, json.dumps(handler.accepted[3]))
        self.assertEqual(saved[-1], "c7")
        self.assertLessEqual(len(handler.posts), 30)
        self.assertEqual(self.shipper.STATUS.state, "ok")
        self.assertIn("replaced the journal entry at cursor c3 with a placeholder", self.log.getvalue())

    def test_three_400s_for_a_single_entry_produce_one_placeholder(self):
        handler = self.collector(refuse_poison(400))
        sender, saved = self.sender(1, poison_at=0)
        for _ in range(3):
            self.retry(sender)
        self.assertEqual(sender.pending, [])
        self.assertEqual(len(handler.posts), 4)
        self.assertEqual(self.solo_posts(handler, POISON), [0, 1, 2])
        (stand_in,) = handler.accepted
        self.assertEqual((stand_in["fields"]["placeholder"], stand_in["fields"]["http_status"]), ("true", "400"))
        self.assertEqual(saved, ["c0"])

    def test_a_401_holds_the_stream(self):
        handler = self.collector(always(401))
        sender, saved = self.sender(5)
        for _ in range(12):
            self.retry(sender)
            self.assertTrue(sender.holding)
            self.assertAlmostEqual(sender.retry_at - self.clock.now, 60.0, places=3)
        # Retries forced sooner (SIGHUP) add no log lines: once a minute at most.
        for _ in range(3):
            self.clock.now += 1
            sender.flush()
        self.assertEqual(saved, [])
        self.assertEqual(len(sender.pending), 5)
        self.assertEqual(handler.accepted, [])
        self.assertTrue(all(len(post) == 5 for post in handler.posts), "a 401 never splits, probes or replaces")
        token_lines = [line for line in self.log.getvalue().splitlines() if "ingest token" in line]
        self.assertEqual(len(token_lines), 12)
        self.assertEqual(self.shipper.STATUS.state, "stalled")
        handler.respond = staticmethod(ok)
        self.retry(sender)
        self.assertEqual([e["message"] for e in handler.accepted], ["m0", "m1", "m2", "m3", "m4"])
        self.assertEqual(saved, ["c4"])
        self.assertEqual(self.shipper.STATUS.state, "ok")

    def test_repeated_503s_never_probe_and_never_produce_a_placeholder(self):
        handler = self.collector(always(503))
        sender, saved = self.sender(4)
        for _ in range(80):
            self.retry(sender)
            self.assertLessEqual(sender.retry_at - self.clock.now, 60.0)
        self.assertFalse(any(is_probe(post[0]) for post in handler.posts), "a 503 is never evidence")
        self.assertEqual(handler.accepted, [])
        self.assertEqual(saved, [])
        self.assertEqual(len(sender.pending), 4)
        handler.respond = staticmethod(ok)
        self.run_down(sender)
        self.assertEqual([e["message"] for e in handler.accepted], ["m0", "m1", "m2", "m3"])
        self.assertEqual(saved[-1], "c3")

    def test_a_resetting_entry_is_replaced_only_after_three_spaced_rounds(self):
        handler = self.collector(ok)
        times = []

        def reset(events):
            times.append((self.clock.now, bool(events) and is_probe(events[0])))
            return has_poison(events)
        handler.reset = staticmethod(reset)
        sender, saved = self.sender(4, poison_at=1)
        self.run_down(sender, limit=200)
        self.assertEqual(sender.pending, [])
        accepted = handler.accepted
        self.assertEqual(accepted[0]["message"], "m0")
        self.assertEqual([is_probe(e) for e in accepted[1:4]], [True, True, True])
        self.assertEqual(accepted[4]["fields"]["poison"], "true")
        self.assertEqual([e["message"] for e in accepted[5:]], ["m2", "m3"])
        probe, stand_in = accepted[1]["fields"], accepted[4]["fields"]
        self.assertEqual(probe["cursor"], "c1")
        self.assertEqual((stand_in["cursor"], stand_in["http_status"]), ("c1", "0"))
        self.assertEqual(stand_in["size"], str(len(json.dumps(self.event(1, poison=True)).encode())))
        self.assertNotIn(POISON, json.dumps(accepted[1:5]))
        # Five failures on its own before the first probe, then rounds spaced apart.
        first_probe = next(i for i, post in enumerate(handler.posts) if is_probe(post[0]))
        solo = self.solo_posts(handler, POISON)
        self.assertEqual(len([i for i in solo if i < first_probe]), 5)
        probe_times = [t for t, probing in times if probing]
        self.assertEqual(len(probe_times), 3)
        self.assertGreaterEqual(probe_times[1] - probe_times[0], self.shipper.ROUND_DELAY_MIN)
        self.assertGreaterEqual(probe_times[2] - probe_times[1], 2 * self.shipper.ROUND_DELAY_MIN)
        self.assertEqual(saved[-1], "c3")
        log = self.log.getvalue()
        self.assertIn("round 1 of 3", log)
        self.assertIn("round 2 of 3", log)
        self.assertIn("ALERT: the journal entry at cursor c1", log)
        payload = self.shipper._heartbeat_payload()
        self.assertEqual((payload["shipper_state"], payload["poison_cursor"]), ("isolated_poison", "c1"))
        self.assertTrue(self.shipper._send_heartbeat())
        self.assertEqual(handler.heartbeats[-1]["poison_cursor"], "c1")
        payload = self.shipper._heartbeat_payload()
        self.assertEqual(payload["shipper_state"], "ok")
        self.assertNotIn("poison_cursor", payload)

    def test_throttling_and_busy_answers_never_count_toward_poison(self):
        answers = [(429, {}), (408, {}), (503, {"Retry-After": "5"}),
                   (502, {"Retry-After": "5"}), (504, {"Retry-After": "2"})]
        state = {"i": 0}

        def respond(events):
            if has_poison(events):
                status, headers = answers[state["i"] % len(answers)]
                state["i"] += 1
                return status, {}, headers
            return ok(events)
        handler = self.collector(respond)
        sender, saved = self.sender(3, poison_at=1)
        for _ in range(120):
            self.retry(sender)
        self.assertFalse(any(is_probe(post[0]) for post in handler.posts))
        self.assertFalse([e for e in handler.accepted if e.get("fields", {}).get("placeholder")])
        self.assertEqual(sender.pending[0][1], "c1", "the entry is kept")
        self.assertEqual((sender.solo_transients, sender.poison_rounds), (0, 0))
        handler.respond = staticmethod(ok)
        self.run_down(sender)
        self.assertEqual([e["message"] for e in handler.accepted], ["m0", POISON, "m2"])
        self.assertEqual(saved[-1], "c2")

    def test_a_throttling_answer_between_rounds_starts_the_count_over(self):
        handler = self.collector(ok)
        handler.reset = staticmethod(has_poison)
        sender, saved = self.sender(3, poison_at=1)
        for _ in range(100):
            self.retry(sender)
            if sender.poison_rounds == 1:
                break
        self.assertEqual(sender.poison_rounds, 1)
        once = {"done": False}

        def throttle_once(events):
            if has_poison(events) and not once["done"]:
                once["done"] = True
                return 429, {}, {}
            return ok(events)
        handler.reset = staticmethod(lambda events: has_poison(events) and once["done"])
        handler.respond = staticmethod(throttle_once)
        self.retry(sender)
        self.assertTrue(once["done"])
        self.assertEqual((sender.poison_rounds, sender.solo_transients), (0, 0))
        self.run_down(sender, limit=300)
        self.assertEqual(sender.pending, [])
        probes = [e for e in handler.accepted if is_probe(e)]
        self.assertEqual(len(probes), 1 + self.shipper.POISON_ROUNDS)
        poison = [e for e in handler.accepted if e.get("fields", {}).get("poison") == "true"]
        self.assertEqual(len(poison), 1)
        self.assertEqual(saved[-1], "c2")

    def test_an_entry_over_the_send_cap_is_shortened_before_it_is_first_sent(self):
        handler = self.collector(ok)
        sender, saved = self.sender(1)
        big = "x" * (300 * 1024)
        sender.pending[0][0]["message"] = big
        self.retry(sender)
        self.assertEqual(sender.pending, [])
        self.assertEqual(len(handler.posts), 1, "shortened before the first send, not after a refusal")
        sent = handler.accepted[0]
        self.assertTrue(sent["truncated"])
        self.assertEqual(sent["original_message_length"], len(big))
        self.assertLessEqual(len(sent["message"]), self.shipper.MAX_MESSAGE + 64)
        self.assertEqual(saved, ["c0"])

    def test_a_failing_probe_means_the_collector_is_failing_as_a_whole(self):
        for probe_answer in ("refused", "reset"):
            with self.subTest(probe=probe_answer):
                def respond(events):
                    return (400, {}, {}) if is_probe(events[0]) else ok(events)
                handler = self.collector(respond if probe_answer == "refused" else ok)
                handler.reset = staticmethod(
                    has_poison if probe_answer == "refused"
                    else (lambda events: has_poison(events) or is_probe(events[0])))
                sender, _saved = self.sender(4, poison_at=1)
                for _ in range(60):
                    self.retry(sender)
                self.assertTrue(any(is_probe(post[0]) for post in handler.posts))
                self.assertFalse([e for e in handler.accepted if e.get("fields", {}).get("placeholder")])
                self.assertEqual(sender.pending[0][1], "c1", "the entry is kept")
                self.assertIn("the content-free probe failed as well", self.log.getvalue())

    def test_an_entry_that_gets_through_right_after_the_probe_is_delivered(self):
        handler = self.collector(ok)
        resets = {"left": 5}

        def reset(events):
            if events and events[0].get("message") == "m0" and resets["left"]:
                resets["left"] -= 1
                return True
            return False
        handler.reset = staticmethod(reset)
        sender, saved = self.sender(1)
        for _ in range(5):
            self.retry(sender)
        self.assertEqual(sender.pending, [])
        self.assertTrue(is_probe(handler.accepted[0]))
        self.assertEqual(handler.accepted[1]["message"], "m0")
        self.assertEqual(len(handler.accepted), 2)
        self.assertEqual(saved, ["c0"])
        self.assertEqual(self.shipper.STATUS.poison_cursor, "")

    def test_a_refusal_with_retry_after_is_still_a_refusal(self):
        # Retry-After changes the meaning of a 502 or 504 only.
        handler = self.collector(
            lambda events: (400, {}, {"Retry-After": "5"}) if has_poison(events) else ok(events))
        sender, saved = self.sender(1, poison_at=0)
        for _ in range(3):
            self.retry(sender)
        self.assertEqual(sender.pending, [])
        (stand_in,) = handler.accepted
        self.assertEqual((stand_in["fields"]["placeholder"], stand_in["fields"]["http_status"]), ("true", "400"))
        self.assertEqual(saved, ["c0"])

    def test_a_transient_answer_restarts_the_refusal_count(self):
        answers = sequence([(400, {}), (400, {}), (503, {}), (400, {}), (400, {}), (400, {})])
        handler = self.collector(lambda events: answers(events) if has_poison(events) else ok(events))
        sender, _saved = self.sender(1, poison_at=0)
        for _ in range(5):
            self.retry(sender)
        self.assertEqual(handler.accepted, [], "400, 400, 503, 400, 400 is not three refusals in a row")
        self.retry(sender)
        self.assertEqual(handler.accepted[0]["fields"]["placeholder"], "true")

    def test_failing_batches_are_split_and_nothing_is_dropped(self):
        handler = self.collector(lambda events: (503, {}, {}) if len(events) > 2 else ok(events))
        sender, saved = self.sender(8)
        self.run_down(sender)
        self.assertEqual([e["message"] for e in handler.accepted], ["m%d" % i for i in range(8)])
        self.assertEqual(saved[-1], "c7")
        self.assertEqual(self.shipper.STATUS.state, "ok")

    def test_a_collector_refusing_everything_gets_no_placeholders(self):
        handler = self.collector(always(500))
        sender, saved = self.sender(3)
        for _ in range(12):
            self.retry(sender)
        self.assertEqual(handler.accepted, [])
        self.assertEqual(len(sender.pending), 3)
        self.assertEqual(saved, [])
        self.assertTrue(any(post[0].get("fields", {}).get("placeholder") for post in handler.posts),
                        "the placeholder is tried")
        self.assertIn("did not accept a placeholder either", self.log.getvalue())
        handler.respond = staticmethod(ok)
        self.run_down(sender)
        self.assertEqual([e["message"] for e in handler.accepted], ["m0", "m1", "m2"])

    def test_a_503_with_retry_after_backs_off_and_then_succeeds(self):
        handler = self.collector(sequence([(503, {"Retry-After": "7"})]))
        sender, saved = self.sender(3)
        sender.flush()
        self.assertTrue(sender.holding)
        self.assertAlmostEqual(sender.retry_at - self.clock.now, 7.0, places=3)
        self.assertEqual(self.shipper.STATUS.state, "stalled")
        self.assertTrue(self.shipper.STATUS.stalled_since.endswith("Z"))
        self.clock.now += 7
        sender.flush()
        self.assertFalse(sender.holding)
        self.assertEqual([e["message"] for e in handler.accepted], ["m0", "m1", "m2"])
        self.assertEqual(saved, ["c2"])
        self.assertEqual(self.shipper.STATUS.state, "ok")
        self.assertEqual(self.shipper.STATUS.stalled_since, "")
        self.assertIn("shipper ok", self.log.getvalue())

    def test_retry_after_is_capped(self):
        self.collector(sequence([(429, {"Retry-After": "3600"})]))
        sender, _saved = self.sender(1)
        sender.flush()
        self.assertAlmostEqual(sender.retry_at - self.clock.now, 60.0, places=3)

    def test_a_200_with_rejected_events_advances(self):
        handler = self.collector(lambda events: (
            200, {"inserted": len(events) - 1, "rejected": [{"index": 1, "reason": "bad timestamp"}]}, {}))
        sender, saved = self.sender(3)
        sender.flush()
        self.assertFalse(sender.holding)
        self.assertEqual(sender.pending, [])
        self.assertEqual(saved, ["c2"])
        self.assertEqual(len(handler.posts), 1)
        self.assertIn("collector rejected the event at cursor c1 (bad timestamp); not retried",
                      self.log.getvalue())

    def test_the_heartbeat_reports_the_shipper_state(self):
        self.collector(always(503))
        body = json.loads(self.shipper._heartbeat_body())
        self.assertEqual((body["shipper_state"], body["stalled_since"]), ("ok", ""))
        sender, _saved = self.sender(1)
        sender.flush()
        body = json.loads(self.shipper._heartbeat_body())
        self.assertEqual(body["shipper_state"], "stalled")
        self.assertRegex(body["stalled_since"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertTrue(body["heartbeat"])


FAKE_JOURNALCTL = """#!/bin/sh
echo "$*" >> "$EH_JOURNAL_LOG"
case "$*" in
  *"-n 1 -o json"*)
    echo '{"__CURSOR": "c0", "MESSAGE": "before the shipper started", "_SYSTEMD_UNIT": "x.service"}' ;;
  *"-f"*)
    i=1
    while [ $i -le 25 ]; do
      printf '{"__CURSOR": "c%d", "MESSAGE": "m%d", "_SYSTEMD_UNIT": "test.service", "PRIORITY": "6", "__REALTIME_TIMESTAMP": "1700000000000000"}\\n' $i $i
      i=$((i + 1))
    done
    exec sleep 600 ;;
esac
"""

WRAPPER = """import importlib.util, sys
spec = importlib.util.spec_from_file_location("ship_journal", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.CURSOR_FILE = sys.argv[2]
sys.exit(module.main())
"""


class MainLoopTest(unittest.TestCase):
    def test_an_outage_delays_events_but_loses_none(self):
        server, handler = _serve(sequence([(503, {}), (503, {})]))
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "bin").mkdir()
            journalctl = tmp / "bin" / "journalctl"
            journalctl.write_text(FAKE_JOURNALCTL)
            journalctl.chmod(stat.S_IRWXU)
            (tmp / "ship_journal.py").write_text(SHIPPER_PY)
            (tmp / "wrapper.py").write_text(WRAPPER)
            cursor = tmp / "cursor"
            env = dict(os.environ,
                       PATH=str(tmp / "bin") + os.pathsep + os.environ.get("PATH", ""),
                       EH_COLLECTOR_URL="http://127.0.0.1:%d/ingest" % server.server_address[1],
                       EH_COLLECTOR_TOKEN="", EH_BATCH="10", EH_INTERVAL="0.2",
                       EH_HEARTBEAT="5", EH_JOURNAL_LOG=str(tmp / "journalctl.log"))
            proc = subprocess.Popen([sys.executable, str(tmp / "wrapper.py"),
                                     str(tmp / "ship_journal.py"), str(cursor)],
                                    env=env, stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 40
                while time.monotonic() < deadline and len(handler.accepted) < 25:
                    time.sleep(0.2)
            finally:
                proc.send_signal(signal.SIGTERM)
                try:
                    _out, err = proc.communicate(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    _out, err = proc.communicate()
                server.shutdown()
                server.server_close()
            messages = [event["message"] for event in handler.accepted]
            self.assertEqual(messages, ["m%d" % i for i in range(1, 26)], err)
            self.assertGreaterEqual(len(handler.posts), 3)
            self.assertIn("retrying with backoff", err)
            self.assertIn("shipper ok", err)
            self.assertEqual(cursor.read_text(), "c25")
            follow = [line for line in (tmp / "journalctl.log").read_text().splitlines() if "-f" in line]
            self.assertEqual(follow, ["-o json -f --after-cursor=c0"])
            self.assertTrue(handler.heartbeats, "the heartbeat runs")
            self.assertIn("shipper_state", handler.heartbeats[0])


class ShipperTextTest(unittest.TestCase):
    def test_the_queue_is_bounded_and_nothing_is_dropped_for_space(self):
        self.assertIn("lines = queue.Queue(maxsize=QUEUE_LINES)", SHIPPER_PY)
        self.assertNotIn("MAX_PENDING", SHIPPER_PY)
        self.assertNotIn("dropped %d oldest", SHIPPER_PY)


if __name__ == "__main__":
    unittest.main()
