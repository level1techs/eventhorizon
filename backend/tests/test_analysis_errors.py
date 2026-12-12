"""LLM analysis failures map to the codes the UI explains.

POST /api/v1/analyze answers a failed model call with a status and a
``code`` the UI turns into advice (LlmErrorAlert): llm_timeout (504),
llm_unreachable, llm_http_error, llm_bad_response, llm_empty_response and
llm_truncated_response (502), llm_prompt_too_large (413).  An answer cut off
at the output budget is retried once with twice the budget (capped at
16000 tokens), unless it already parsed.

The model is a real HTTP server on localhost speaking the OpenAI chat
completions shape, so the collector's own HTTP client, timeouts and error
handling are what is tested.
"""
import json
import os
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from app.config import settings
from tests.api_case import ApiCase

LLM_SETTINGS = (
    "llm_enabled", "llm_endpoint", "llm_api_key", "llm_model", "llm_timeout",
    "llm_max_tokens", "llm_max_events", "llm_max_message_chars", "llm_max_prompt_chars",
)
HOLD = object()  # an answer that never comes


def completion(content, finish="stop", reasoning=0):
    return {"choices": [{"message": {"content": content}, "finish_reason": finish}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5,
                      "completion_tokens_details": {"reasoning_tokens": reasoning}}}


ANALYSIS = json.dumps({"summary": "ok", "findings": [
    {"title": "Odd logon", "severity": "high", "type": "security", "description": "d"}]})


class _ModelHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        self.server.requests.append({"path": self.path, "body": json.loads(self.rfile.read(length) or b"{}"),
                                     "authorization": self.headers.get("authorization")})
        status, payload = self.server.answers.pop(0) if self.server.answers else (500, {"error": "unexpected call"})
        if payload is HOLD:
            self.server.release.wait(10)
            return
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            pass  # the collector gave up first

    def log_message(self, *args):
        pass


class AnalyzeFailureTest(ApiCase):
    def setUp(self):
        super().setUp()
        saved = {name: getattr(settings, name) for name in LLM_SETTINGS}
        self.addCleanup(lambda: [setattr(settings, k, v) for k, v in saved.items()])
        proxy_free = mock.patch.dict(os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})
        proxy_free.start()
        self.addCleanup(proxy_free.stop)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _ModelHandler)
        self.server.daemon_threads = True
        self.server.answers, self.server.requests = [], []
        self.server.release = threading.Event()
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()

        def stop():
            self.server.release.set()
            self.server.shutdown()
            self.server.server_close()
            thread.join(5)

        self.addCleanup(stop)
        settings.llm_enabled = True
        settings.llm_endpoint = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        settings.llm_api_key = ""
        settings.llm_model = "test-model"
        settings.llm_timeout = 5.0
        settings.llm_max_tokens = 1000
        self.event_id = self.insert_event(message="An account failed to log on")

    def answer(self, *answers):
        self.server.answers.extend(answers)

    def analyze(self, payload=None):
        return self.client.post("/api/v1/analyze", json=payload or {"event_id": self.event_id})

    def failure(self, status, code):
        response = self.analyze()
        self.assertEqual(response.status_code, status, response.text)
        body = response.json()
        self.assertEqual((body["code"], body["endpoint"]), (code, settings.llm_endpoint))
        return body

    def budgets(self):
        return [request["body"]["max_tokens"] for request in self.server.requests]

    def test_a_good_answer_creates_findings(self):
        settings.llm_api_key = "sk-test-key-0123456789"
        self.answer((200, completion("```json\n" + ANALYSIS + "\n```")))
        response = self.analyze()
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual((len(body["findings_created"]), body["analysis"]["summary"]), (1, "ok"))
        request = self.server.requests[0]
        self.assertEqual((request["path"], request["body"]["model"], request["body"]["max_tokens"]),
                         ("/v1/chat/completions", "test-model", 1000))
        self.assertEqual(request["authorization"], "Bearer sk-test-key-0123456789")
        self.assertNotIn("sk-test-key-0123456789", response.text)

    def test_text_that_is_not_json_is_kept_raw(self):
        self.answer((200, completion("The logon looks routine.")))
        body = self.analyze().json()
        self.assertEqual((body["analysis"], body["findings_created"]), ({"raw": "The logon looks routine."}, []))

    def test_a_model_that_does_not_answer_in_time_is_a_504(self):
        settings.llm_timeout = 0.3
        self.answer((200, HOLD))
        self.failure(504, "llm_timeout")

    def test_an_unreachable_endpoint_is_a_502(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        settings.llm_endpoint = f"http://127.0.0.1:{closed_port}/v1"
        self.failure(502, "llm_unreachable")

    def test_an_upstream_error_is_a_502_with_its_status(self):
        self.answer((500, {"error": "model crashed"}), (401, {"error": "bad key"}))
        body = self.failure(502, "llm_http_error")
        self.assertEqual(body["upstream_status"], 500)
        self.assertIn("model crashed", body["error"])
        self.assertEqual(self.failure(502, "llm_http_error")["upstream_status"], 401)

    def test_a_context_overflow_is_a_413(self):
        self.answer((400, {"error": {"message": "This model's maximum context length is 8192 tokens"}}),
                    (413, b"Request Entity Too Large"),
                    (400, {"error": {"message": "unknown field 'temperature'"}}))
        self.assertEqual(self.failure(413, "llm_prompt_too_large")["upstream_status"], 400)
        self.assertEqual(self.failure(413, "llm_prompt_too_large")["upstream_status"], 413)
        self.failure(502, "llm_http_error")  # a 400 about something else

    def test_a_prompt_over_the_configured_cap_is_a_413_without_calling_the_model(self):
        settings.llm_max_prompt_chars = 200
        self.event_id = self.insert_event(message="x" * 1000)
        response = self.analyze()
        self.assertEqual(response.status_code, 413, response.text)
        body = response.json()
        self.assertEqual(body["code"], "llm_prompt_too_large")
        self.assertGreater(body["prompt_chars"], 200)
        self.assertEqual(body["max_prompt_chars"], 200)
        self.assertEqual(self.server.requests, [])

    def test_configured_event_and_message_caps_shape_the_prompt(self):
        settings.llm_max_events = 2
        settings.llm_max_message_chars = 10
        second = self.insert_event(message="B" * 100)
        third = self.insert_event(message="C" * 100)
        self.answer((200, completion(ANALYSIS)))
        response = self.analyze({"event_ids": [self.event_id, second, third]})
        self.assertEqual(response.status_code, 200, response.text)
        prompt = self.server.requests[0]["body"]["messages"][1]["content"]
        self.assertIn("Showing 2 of 3 evidence events", prompt)
        self.assertIn("1 omitted; the first 2 were kept", prompt)
        self.assertIn("truncated to 10 characters", prompt)
        self.assertIn("An account … [truncated]", prompt)
        self.assertIn("BBBBBBBBBB … [truncated]", prompt)
        self.assertNotIn("BBBBBBBBBBB", prompt)

    def test_a_malformed_answer_is_a_502(self):
        self.answer((200, {"choices": []}), (200, b"<html>gateway</html>"), (200, {"id": "no choices"}))
        for _ in range(3):
            self.failure(502, "llm_bad_response")

    def test_an_exhausted_budget_is_retried_once_with_twice_the_tokens(self):
        self.answer((200, completion("", reasoning=950)), (200, completion(ANALYSIS)))
        response = self.analyze()
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(self.budgets(), [1000, 2000])
        self.assertEqual(response.json()["context"]["finish_reason"], "stop")

    def test_still_empty_after_the_retry_is_a_502(self):
        self.answer((200, completion("", reasoning=1000)), (200, completion("", reasoning=2000)))
        self.failure(502, "llm_empty_response")
        self.assertEqual(self.budgets(), [1000, 2000])

    def test_truncated_json_is_retried_then_reported(self):
        self.answer((200, completion('{"summary": "cut', finish="length")),
                    (200, completion('{"summary": "still cut', finish="length")))
        body = self.failure(502, "llm_truncated_response")
        self.assertEqual(body["finish_reason"], "length")
        self.assertEqual(self.budgets(), [1000, 2000])

    def test_json_that_parses_at_the_cap_is_kept_without_a_retry(self):
        self.answer((200, completion(ANALYSIS, finish="length")))
        self.assertEqual(self.analyze().status_code, 200)
        self.assertEqual(self.budgets(), [1000])

    def test_the_retry_budget_is_capped(self):
        settings.llm_max_tokens = 12000
        self.answer((200, completion("", reasoning=12000)), (200, completion(ANALYSIS)))
        self.assertEqual(self.analyze().status_code, 200)
        self.assertEqual(self.budgets(), [12000, 16000])
        # At the cap there is nothing to retry with.
        settings.llm_max_tokens = 16000
        self.answer((200, completion("", reasoning=16000)))
        self.failure(502, "llm_empty_response")
        self.assertEqual(self.budgets(), [12000, 16000, 16000])

    def test_requests_the_collector_cannot_send(self):
        self.assertEqual(self.client.post("/api/v1/analyze", content=b"{not json",
                                          headers={"content-type": "application/json"}).status_code, 400)
        self.assertEqual(self.analyze({"event_id": 999999}).status_code, 404)
        self.assertEqual(self.analyze({"computer": "nobody"}).status_code, 404)
        settings.llm_enabled = False
        response = self.analyze()
        self.assertEqual((response.status_code, response.json()["code"]), (400, "llm_not_configured"))
        settings.llm_enabled, settings.llm_endpoint = True, ""
        self.assertEqual(self.analyze().json()["code"], "llm_not_configured")
        self.assertEqual(self.server.requests, [])


if __name__ == "__main__":
    unittest.main()
