"""Admin authentication modes, their 401 answers, and the route table.

WELC_AUTH_MODE selects bearer, basic, any (either), auto (any, once a
credential is configured) or none.  A 401 lists the schemes the deployment
accepts and challenges with Bearer whenever Bearer is accepted: a Basic
challenge makes browsers open a native credential dialog over the UI's own
sign-in.  Every /api route outside a short, reviewed allow-list requires a
credential, so a new router is locked down by default.
"""
import base64
import re
import unittest

from fastapi.routing import APIRoute

from app import auth
from app.config import ensure_admin_credential, settings
from app.main import app
from tests.api_case import (
    ADMIN_PASSWORD, ADMIN_TOKEN, ADMIN_USER, ApiCase, basic, basic_value, bearer,
)

CONFIG = "/api/v1/config"
REALM = 'realm="Event Horizon"'

# The /api routes that need no admin credential: endpoint onboarding, which
# runs before credentials exist, the ingest routes (they have their own
# token), public diagnostics and the API root.  Changing this list is a
# security decision; this test makes it a visible one.
PUBLIC_API_ROUTES = {
    ("GET", "/api/v1"),
    ("GET", "/api/v1/health"),
    ("POST", "/api/v1/events/ingest"),
    ("GET", "/api/v1/events/ingest"),
    ("POST", "/api/v1/events/_bulk"),
    ("GET", "/api/v1/config/tls"),
    ("GET", "/api/v1/config/ca-cert"),
    ("GET", "/api/v1/config/ca-info"),
    ("GET", "/api/v1/config/sysmon-config"),
    ("GET", "/api/v1/helper/windows"),
    ("GET", "/api/v1/helper/linux"),
    ("GET", "/api/v1/config/windows-helper"),
    ("GET", "/api/v1/config/linux-helper"),
}


def api_routes():
    """(method, path) of every API route the app serves."""
    found = set()
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/api"):
            found.update((method, route.path) for method in route.methods)
    return found


def raw_basic(raw: bytes):
    return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}


class _AuthCase(ApiCase):
    def configure(self, mode, token="", user="", password=""):
        settings.auth_mode = mode
        settings.admin_token = token
        settings.admin_user, settings.admin_password = user, password

    def status(self, headers=None, path=CONFIG):
        return self.client.get(path, headers=headers or {}).status_code

    def refused(self, headers=None, path=CONFIG):
        response = self.client.get(path, headers=headers or {})
        self.assertEqual(response.status_code, 401, response.text)
        self.assertEqual(response.headers["cache-control"], "no-store")
        return response.json()["auth"], response.headers.get("www-authenticate")


class ModeTest(_AuthCase):
    def test_bearer_mode_accepts_only_the_token(self):
        self.configure("bearer", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD)
        self.assertEqual(self.status(bearer(ADMIN_TOKEN)), 200)
        self.assertEqual(self.refused(basic(ADMIN_USER, ADMIN_PASSWORD)), (["bearer"], f"Bearer {REALM}"))

    def test_basic_mode_accepts_only_user_and_password(self):
        self.configure("basic", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD)
        self.assertEqual(self.status(basic(ADMIN_USER, ADMIN_PASSWORD)), 200)
        self.assertEqual(self.refused(bearer(ADMIN_TOKEN)), (["basic"], f"Basic {REALM}"))

    def test_any_and_auto_accept_either_and_challenge_with_bearer(self):
        for mode in ("any", "auto"):
            with self.subTest(mode=mode):
                self.configure(mode, ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD)
                self.assertEqual(self.status(bearer(ADMIN_TOKEN)), 200)
                self.assertEqual(self.status(basic(ADMIN_USER, ADMIN_PASSWORD)), 200)
                # Bearer, never Basic, while Bearer is accepted: no browser dialog.
                self.assertEqual(self.refused(), (["bearer", "basic"], f"Bearer {REALM}"))

    def test_auto_advertises_only_the_configured_schemes(self):
        self.configure("auto", user=ADMIN_USER, password=ADMIN_PASSWORD)
        self.assertEqual(self.refused(bearer(ADMIN_TOKEN)), (["basic"], f"Basic {REALM}"))
        self.configure("auto", token=ADMIN_TOKEN)
        self.assertEqual(self.refused(basic(ADMIN_USER, ADMIN_PASSWORD)), (["bearer"], f"Bearer {REALM}"))
        # A user without a password is no credential.
        self.configure("auto", token=ADMIN_TOKEN, user=ADMIN_USER)
        self.assertEqual(self.refused()[0], ["bearer"])

    def test_none_is_open_even_with_a_credential_configured(self):
        self.configure("none", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD)
        self.assertEqual(self.status(), 200)
        self.assertEqual(self.status(bearer("anything")), 200)
        state = self.client.get(CONFIG).json()["auth"]
        self.assertEqual((state["mode"], state["enabled"]), ("none", False))

    def test_auto_without_a_credential_is_open(self):
        # Startup generates a token before this can happen in a real
        # deployment (ensure_admin_credential); the middleware alone is open.
        self.configure("auto")
        self.assertEqual(self.status(), 200)

    def test_an_unknown_mode_falls_back_to_auto(self):
        self.configure("sideways", ADMIN_TOKEN)
        with self.assertLogs("app.auth", level="WARNING") as logs:
            self.assertEqual(self.status(bearer(ADMIN_TOKEN)), 200)
            self.assertEqual(self.refused(), (["bearer"], f"Bearer {REALM}"))
        self.assertIn("Unknown WELC_AUTH_MODE", logs.output[0])

    def test_the_mode_value_is_trimmed_and_case_insensitive(self):
        self.configure("  BASIC ", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD)
        self.assertEqual(self.refused(bearer(ADMIN_TOKEN))[0], ["basic"])
        self.configure(" None", ADMIN_TOKEN)
        self.assertEqual(self.status(), 200)

    def test_the_startup_line_states_the_posture(self):
        cases = [
            (("none", ADMIN_TOKEN), "AUTH: DISABLED -- WELC_AUTH_MODE=none"),
            (("auto",), "AUTH: DISABLED -- no credentials configured"),
            (("auto", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD), "AUTH: enabled (bearer+basic), mode=any"),
            (("basic", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD), "AUTH: enabled (basic), mode=basic"),
        ]
        for config, expected in cases:
            with self.subTest(config=config[0]):
                self.configure(*config)
                with self.assertLogs("app.auth", level="INFO") as logs:
                    auth.log_auth_state()
                self.assertIn(expected, "\n".join(logs.output))
                self.assertNotIn(ADMIN_TOKEN, "\n".join(logs.output))


class CredentialParsingTest(_AuthCase):
    def setUp(self):
        super().setUp()
        self.configure("any", ADMIN_TOKEN, ADMIN_USER, ADMIN_PASSWORD)

    def test_scheme_names_are_case_insensitive(self):
        self.assertEqual(self.status({"Authorization": f"bearer {ADMIN_TOKEN}"}), 200)
        self.assertEqual(self.status({"Authorization": f"BASIC {basic_value(ADMIN_USER, ADMIN_PASSWORD)}"}), 200)

    def test_a_password_may_contain_colons_and_any_unicode(self):
        password = "pa:ss" + chr(0xE4) + chr(0x2603) + "-long-enough"
        self.configure("basic", user="b" + chr(0xF6) + "b", password=password)
        self.assertEqual(self.status(basic("b" + chr(0xF6) + "b", password)), 200)

    def test_bad_credentials_are_refused_without_an_error(self):
        bad = {
            "wrong token": bearer(ADMIN_TOKEN + "x"),
            "token prefix": bearer(ADMIN_TOKEN[:-1]),
            "empty bearer": {"Authorization": "Bearer "},
            "no scheme": {"Authorization": ADMIN_TOKEN},
            "wrong password": basic(ADMIN_USER, ADMIN_PASSWORD + "x"),
            "wrong user": basic("root", ADMIN_PASSWORD),
            "not base64": {"Authorization": "Basic !!!not-base64!!!"},
            "no colon": raw_basic(ADMIN_USER.encode() + ADMIN_PASSWORD.encode()),
            "not UTF-8": raw_basic(b"admin:" + bytes([0xFF, 0xFE, 0xFD])),
            "token as basic": {"Authorization": f"Basic {ADMIN_TOKEN}"},
            "basic as bearer": bearer(basic_value(ADMIN_USER, ADMIN_PASSWORD)),
            "non-ASCII token": {"Authorization": ("Bearer t" + chr(0xF6) + "ken").encode("latin-1")},
        }
        for label, headers in bad.items():
            with self.subTest(label):
                self.assertEqual(self.refused(headers)[0], ["bearer", "basic"])

    def test_a_trailing_slash_does_not_bypass_auth(self):
        self.assertEqual(self.status(path=CONFIG + "/"), 401)
        self.assertEqual(self.status(path="/api/v1/stats/"), 401)
        # A public route stays public (the slash form is simply not a route).
        self.assertNotEqual(self.client.get("/api/v1/health/").status_code, 401)


class RouteTableTest(_AuthCase):
    def setUp(self):
        super().setUp()
        self.configure("auto", ADMIN_TOKEN)

    def test_the_public_api_routes_are_the_reviewed_list(self):
        public = {(method, path) for method, path in api_routes() if auth.is_public(path, method)}
        self.assertEqual(public, PUBLIC_API_ROUTES)

    def test_every_other_api_route_requires_a_credential(self):
        guarded = sorted(api_routes() - PUBLIC_API_ROUTES)
        self.assertGreater(len(guarded), 30)  # the walk found the routers
        for method, path in guarded:
            url = re.sub(r"\{[^}]+\}", "1", path)
            with self.subTest(method=method, path=path):
                response = self.client.request(method, url, json={} if method in ("POST", "PUT", "PATCH") else None)
                self.assertEqual(response.status_code, 401, response.text)
                self.assertEqual(response.json(), {"detail": "Authentication required", "auth": ["bearer"]})

    def test_public_api_routes_answer_without_a_credential(self):
        for method, path in sorted(PUBLIC_API_ROUTES):
            with self.subTest(method=method, path=path):
                response = self.client.request(method, path, json=[] if method == "POST" else None)
                self.assertNotEqual(response.status_code, 401, response.text)


class LockoutTest(_AuthCase):
    """A mode whose own credential is missing must not lock every admin out."""

    def test_a_mode_without_its_credential_refuses_to_start_or_works(self):
        cases = [
            ("basic", {}),
            ("basic", {"token": ADMIN_TOKEN}),
            ("bearer", {"user": ADMIN_USER, "password": ADMIN_PASSWORD}),
        ]
        for mode, credentials in cases:
            with self.subTest(mode=mode, configured=sorted(credentials)):
                self.configure(mode, **credentials)
                try:
                    ensure_admin_credential()
                except RuntimeError:
                    continue  # refusing to start with the reason is a fix
                offered = []
                if settings.admin_token:
                    offered.append(bearer(settings.admin_token))
                if settings.admin_user and settings.admin_password:
                    offered.append(basic(settings.admin_user, settings.admin_password))
                self.assertIn(200, [self.status(headers) for headers in offered])


if __name__ == "__main__":
    unittest.main()
