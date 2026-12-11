"""The history actor comes from verified state only.

The auth middleware records the sign-in method it verified in
``request.state.auth_scheme``; history.request_actor turns that and the
client address into the actor.  Text a client puts in the Authorization
header is never the actor: with admin auth off the header is not checked at
all, so a client could otherwise choose its own actor, or store a password
typed into the wrong field in a table that can never be cleaned.
"""
import unittest

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from app import auth, history
from app.config import settings
from tests.api_case import ADMIN_PASSWORD, ADMIN_TOKEN, ADMIN_USER, basic, bearer

SAVED = ("auth_mode", "admin_token", "admin_user", "admin_password")

probe = FastAPI()


@probe.middleware("http")
async def _auth(request, call_next):
    return await auth.auth_middleware(request, call_next)


@probe.post("/api/v1/probe")
async def _route(actor: history.Actor = Depends(history.request_actor)):
    return {"actor": actor.actor, "address": actor.address}


class ActorTest(unittest.TestCase):
    def setUp(self):
        saved = {name: getattr(settings, name) for name in SAVED}
        self.addCleanup(lambda: [setattr(settings, k, v) for k, v in saved.items()])
        self.client = TestClient(probe)
        self.addCleanup(self.client.close)

    def configure(self, mode, token="", user="", password=""):
        settings.auth_mode = mode
        settings.admin_token, settings.admin_user, settings.admin_password = token, user, password

    def actor(self, headers=None):
        response = self.client.post("/api/v1/probe", headers=headers or {})
        return response.status_code, response.json()

    def test_open_mode_records_none_whatever_the_header_says(self):
        self.configure("none")
        for headers in ({}, basic("Mallory", "hunter2"), bearer("chosen-actor-text")):
            with self.subTest(headers=headers):
                self.assertEqual(self.actor(headers), (200, {"actor": "none", "address": "testclient"}))

    def test_the_verified_scheme_is_the_actor(self):
        self.configure("any", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD)
        self.assertEqual(self.actor(bearer(ADMIN_TOKEN))[1]["actor"], "bearer")
        self.assertEqual(self.actor(basic(ADMIN_USER, ADMIN_PASSWORD))[1]["actor"], "basic")
        status, body = self.actor(basic("Mallory", ADMIN_PASSWORD))
        self.assertEqual((status, body["detail"]), (401, "Authentication required"))
        self.configure("bearer", ADMIN_TOKEN)
        self.assertEqual(self.actor(basic(ADMIN_USER, ADMIN_PASSWORD))[0], 401)

    def test_a_request_without_verified_state_is_unknown(self):
        def build(client, scheme=None):
            request = Request({"type": "http", "method": "POST", "path": "/", "headers": [],
                               "client": client, "query_string": b""})
            if scheme is not None:
                request.state.auth_scheme = scheme
            return history.request_actor(request)

        self.assertEqual(build(("192.0.2.7", 5000), "bearer"), history.Actor("bearer", "192.0.2.7"))
        self.assertEqual(build(("2001:db8::10", 5000), "basic"), history.Actor("basic", "2001:db8::10"))
        self.assertEqual(build(None, "none"), history.Actor("none", "unknown"))
        self.assertEqual(build(("192.0.2.7", 5000)), history.Actor("unknown", "192.0.2.7"))
        self.assertEqual(build(("192.0.2.7", 5000), "Basic TWFsbG9yeTpodW50ZXIy").actor, "unknown")
        odd = "evil" + chr(27) + "[31m"
        self.assertEqual(build((odd, 1), "bearer").address, "unknown")
        self.assertEqual(build(("x" * 65, 1), "bearer").address, "unknown")

    def test_public_routes_record_no_scheme_without_a_credential(self):
        self.configure("bearer", ADMIN_TOKEN)
        seen = {}

        @probe.get("/api/v1/health-probe")
        async def _public(request: Request):
            seen["scheme"] = getattr(request.state, "auth_scheme", None)
            return {}

        self.addCleanup(lambda: probe.router.routes.pop())
        original = auth.PUBLIC_EXACT
        auth.PUBLIC_EXACT = original | {"/api/v1/health-probe"}
        self.addCleanup(setattr, auth, "PUBLIC_EXACT", original)
        self.client.get("/api/v1/health-probe")
        self.assertIsNone(seen["scheme"])
        self.client.get("/api/v1/health-probe", headers=bearer(ADMIN_TOKEN))
        self.assertEqual(seen["scheme"], "bearer")


if __name__ == "__main__":
    unittest.main()
