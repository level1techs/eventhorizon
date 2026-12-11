"""Static file serving: containment, SPA fallback, and cache headers.

Requests go to the ASGI app as raw scopes instead of through an HTTP client.
Clients normalise ``..`` segments before sending, so a client-based traversal
test can pass against vulnerable code. Scopes are built the way the server
delivers them: ``raw_path`` as sent on the wire, ``path`` percent-decoded.
"""
import asyncio
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote, unquote

from fastapi import FastAPI

from app.main import CachedStaticFiles
from app.main import app as real_app

CANARY = b"CANARY-outside-static"
INDEX = b"<!doctype html><title>shell</title>"
IMMUTABLE = "public, max-age=31536000, immutable"
DEPTH = "../" * 24  # more than enough to climb from any temp dir to the root


def request(app, path: str, method: str = "GET"):
    """Send one request straight to the ASGI app and return (status, headers, body)."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.4"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": unquote(path),
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"testserver")],
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    asyncio.run(app(scope, receive, send))
    start = next(m for m in messages if m["type"] == "http.response.start")
    headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in start["headers"]}
    body = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return start["status"], headers, body


class StaticFilesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        root = Path(cls._tmp.name)
        static = root / "static"
        (static / "assets").mkdir(parents=True)
        (static / "brand").mkdir()
        (static / "index.html").write_bytes(INDEX)
        (static / "favicon.svg").write_text("<svg/>")
        (static / "brand" / "logo.svg").write_text("<svg/>")
        (static / "assets" / "app-abc123.js").write_text("console.log(1)")

        cls.outside = root / "outside" / "secret.txt"
        cls.outside.parent.mkdir()
        cls.outside.write_bytes(CANARY)
        (static / "escape.txt").symlink_to(cls.outside)
        (static / "assets" / "escape.js").symlink_to(cls.outside)

        api = FastAPI()

        @api.get("/api/v1/ping")
        async def ping():
            return {"ok": True}

        api.mount("/", CachedStaticFiles(directory=static), name="static")
        cls.app = api

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def assert_not_leaked(self, path):
        status, _, body = request(self.app, path)
        self.assertNotIn(CANARY, body, path)
        self.assertNotEqual(status, 500, path)
        return status, body

    def test_absolute_path_is_not_served(self):
        self.assert_not_leaked("/" + str(self.outside))
        self.assert_not_leaked("/" + str(self.outside.resolve()))

    def test_dot_dot_is_not_served(self):
        target = str(self.outside.resolve()).lstrip("/")
        self.assert_not_leaked("/" + DEPTH + target)
        self.assert_not_leaked("/assets/" + DEPTH + target)

    def test_encoded_dot_dot_is_not_served(self):
        target = quote(str(self.outside.resolve()).lstrip("/"))
        self.assert_not_leaked("/assets/" + "%2e%2e/" * 24 + target)
        self.assert_not_leaked("/" + "..%2f" * 24 + target)

    def test_symlink_out_of_static_is_not_served(self):
        self.assert_not_leaked("/escape.txt")
        status, _ = self.assert_not_leaked("/assets/escape.js")
        self.assertEqual(status, 404)

    def test_unrepresentable_paths_are_handled(self):
        status, _, _ = request(self.app, "/x%00y")
        self.assertEqual(status, 404)
        status, _, _ = request(self.app, "/" + "a" * 300)
        self.assertIn(status, (200, 404))
        status, _, _ = request(self.app, "/assets/" + "a" * 300)
        self.assertEqual(status, 404)

    def test_api_paths_stay_json_404s(self):
        for path in ("/api", "/api/", "/api/nope", "/api/v1/nope", "/assets/../api/v1/nope"):
            status, headers, _ = request(self.app, path)
            self.assertEqual(status, 404, path)
            self.assertIn("application/json", headers.get("content-type", ""), path)
        status, _, body = request(self.app, "/api/v1/ping")
        self.assertEqual(status, 200)
        self.assertIn(b'"ok":true', body)

    def test_spa_routes_get_the_shell(self):
        for path in ("/", "/computers/42", "/settings"):
            status, headers, body = request(self.app, path)
            self.assertEqual(status, 200, path)
            self.assertEqual(body, INDEX, path)
            self.assertEqual(headers.get("cache-control"), "no-cache", path)

    def test_missing_assets_are_real_404s(self):
        for path in ("/assets/missing-abc123.js", "/assets", "/assets/"):
            status, _, body = request(self.app, path)
            self.assertEqual(status, 404, path)
            self.assertNotEqual(body, INDEX, path)

    def test_real_files_and_cache_headers(self):
        status, headers, body = request(self.app, "/assets/app-abc123.js")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"console.log(1)")
        self.assertEqual(headers.get("cache-control"), IMMUTABLE)
        for path in ("/favicon.svg", "/brand/logo.svg", "/index.html"):
            status, headers, _ = request(self.app, path)
            self.assertEqual(status, 200, path)
            self.assertEqual(headers.get("cache-control"), "no-cache", path)

    def test_head_matches_get(self):
        _, get_headers, _ = request(self.app, "/assets/app-abc123.js")
        status, head_headers, body = request(self.app, "/assets/app-abc123.js", "HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(head_headers.get("content-length"), get_headers.get("content-length"))
        status, _, _ = request(self.app, "/computers/42", "HEAD")
        self.assertEqual(status, 200)

    def test_other_methods_are_rejected(self):
        status, _, _ = request(self.app, "/computers/42", "POST")
        self.assertEqual(status, 405)


class RealAppWiringTest(unittest.TestCase):
    """The production app must serve files only through CachedStaticFiles."""

    def test_no_catch_all_route_shadows_the_mount(self):
        paths = [getattr(route, "path", "") for route in real_app.routes]
        self.assertNotIn("/{full_path:path}", paths)

    def test_file_outside_static_is_not_served(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = Path(tmp) / "secret.txt"
            secret.write_bytes(CANARY)
            target = str(secret.resolve())
            for path in ("/" + target, "/assets/" + DEPTH + target.lstrip("/")):
                status, _, body = request(real_app, path)
                self.assertNotIn(CANARY, body, path)
                self.assertNotEqual(status, 500, path)


if __name__ == "__main__":
    unittest.main()
