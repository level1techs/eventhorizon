"""Helper-script inputs: only inert values reach a generated script.

Covers app.helper_inputs, the three generators that rely on it, and the
endpoints that resolve the collector address for them.
"""
import asyncio
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import auth as auth_module
from app import database
from app.config import settings
from app.database import init_db
from app.helper_inputs import (
    CollectorEndpoint,
    normalize_host,
    normalize_port,
    require_embeddable_token,
    substitute_once,
)
from app.endpoint import parse_public_url, validate_at_startup
from app.laptop_helper import generate_laptop_script
from app.linux_helper import generate_linux_script
from app.main import app
from app.windows_helper import (
    FORWARDERS,
    build_forwarding_section,
    generate_windows_script,
    get_forwarder_step,
)

HOSTILE_HOSTS = (
    "", " ", "a'b", 'a"b', "a`b", "$(id)", "a;b", "a#>b", "a\r\nb", "a b", "a@b", "a|b",
    "__COLLECTOR_HOST__", "__HOST__", "__TOKEN_PS__", "@@COLLECTOR_URL@@",
    ";touch /tmp/eh-pwned;#__COLLECTOR_HOST__",
    "x';Start-Process calc;'", "münchen.example", "a" * 254, "a" * 64 + ".example",
    "a..b", "collector.example.", "-a.example", "a-.example", "a_b.example",
    "2001:db8::1", "[2001:db8::1]", "http://x.example", "x.example/path", "x.example:8000",
    "1.2.3", "010.1.1.1", "1.2.3.4.5", "x.example%00",
)
HOSTILE_PORTS = ("", "0", "65536", "-1", "80a", "1e3", "8000'", "８０", "8000;id")
HOSTILE_TOKENS = ("a'b", 'a"b', "a b", "a$b", "a`b", "a\nb", "a#b", "a;b", "ä", "$(id)")
VALID = {"host": "192.0.2.10", "port": "8000"}


class HelperInputValidationTest(unittest.TestCase):
    def test_valid_hosts_are_normalised(self):
        cases = {
            "collector.example": "collector.example",
            "Collector.Example": "collector.example",
            " collector.example ": "collector.example",
            "192.0.2.10": "192.0.2.10",
            "eventhorizon": "eventhorizon",
            "localhost": "localhost",
            "xn--mnchen-3ya.example": "xn--mnchen-3ya.example",
            "a" * 63 + ".example": "a" * 63 + ".example",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(normalize_host(value), expected)

    def test_hostile_hosts_are_refused(self):
        for value in HOSTILE_HOSTS:
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_host(value)

    def test_ports(self):
        for value, expected in {"1": "1", "8000": "8000", " 8443 ": "8443", "65535": "65535"}.items():
            self.assertEqual(normalize_port(value), expected)
        for value in HOSTILE_PORTS:
            with self.subTest(value=value), self.assertRaises(ValueError):
                normalize_port(value)

    def test_tokens(self):
        for value in ("", "abc123", "tok_EN.123-xyz", "a+b/c=", "~"):
            self.assertEqual(require_embeddable_token(value), value)
        for value in HOSTILE_TOKENS:
            with self.subTest(value=value), self.assertRaises(ValueError):
                require_embeddable_token(value)

    def test_endpoint(self):
        endpoint = CollectorEndpoint("HTTPS", "Collector.Example", " 8443")
        self.assertEqual(endpoint.base_url, "https://collector.example:8443")
        for scheme in ("", "ftp", "javascript"):
            with self.subTest(scheme=scheme), self.assertRaises(ValueError):
                CollectorEndpoint(scheme, "collector.example", "8000")


class SubstituteOnceTest(unittest.TestCase):
    def test_inserted_text_is_not_rescanned(self):
        self.assertEqual(substitute_once("A B", {"A": "B", "B": "x"}), "B x")

    def test_overlapping_names(self):
        result = substitute_once("__HOSTNAME__ __HOST__", {"__HOST__": "h", "__HOSTNAME__": "n"})
        self.assertEqual(result, "n h")

    def test_empty_mapping(self):
        self.assertEqual(substitute_once("unchanged", {}), "unchanged")


class GeneratorsRefuseUnsafeValuesTest(unittest.TestCase):
    def test_windows_script(self):
        for forwarder in FORWARDERS:
            for host in HOSTILE_HOSTS:
                with self.subTest(forwarder=forwarder, host=host), self.assertRaises(ValueError):
                    generate_windows_script(collector_ip=host, forwarder=forwarder)
            for port in HOSTILE_PORTS[1:]:  # an empty port means "use the default"
                with self.subTest(forwarder=forwarder, port=port), self.assertRaises(ValueError):
                    generate_windows_script(collector_ip=VALID["host"], collector_port=port,
                                            forwarder=forwarder)
        # The Windows script never carries the token, so it has no token to
        # refuse; the route still answers 409 for an unusable one (see
        # HelperEndpointsTest.test_bad_configuration_is_a_409).

    def test_forwarding_section_is_a_choke_point(self):
        for forwarder in FORWARDERS:
            for host in HOSTILE_HOSTS:
                with self.subTest(forwarder=forwarder, host=host), self.assertRaises(ValueError):
                    build_forwarding_section(forwarder, f"http://{host}:8000", host, "8000", "")
                with self.subTest(step=forwarder, host=host), self.assertRaises(ValueError):
                    get_forwarder_step(forwarder, f"http://{host}:8000", host, "8000", "")
            with self.assertRaises(ValueError):
                build_forwarding_section(forwarder, "http://evil.example:8000",
                                         "collector.example", "8000", "")

    def test_laptop_script(self):
        for host in HOSTILE_HOSTS:
            with self.subTest(host=host), self.assertRaises(ValueError):
                generate_laptop_script(collector_ip=host)
        for port in HOSTILE_PORTS[1:]:
            with self.subTest(port=port), self.assertRaises(ValueError):
                generate_laptop_script(collector_ip=VALID["host"], collector_port=port)

    def test_linux_script(self):
        for host in HOSTILE_HOSTS:
            with self.subTest(host=host), self.assertRaises(ValueError):
                generate_linux_script(collector_ip=host)
            if host.strip():
                with self.subTest(hostname=host), self.assertRaises(ValueError):
                    generate_linux_script(collector_ip=VALID["host"], collector_hostname=host)
        for port in HOSTILE_PORTS:
            with self.subTest(port=port), self.assertRaises(ValueError):
                generate_linux_script(collector_ip=VALID["host"], collector_port=port)
        for token in HOSTILE_TOKENS:
            if "\n" in token:
                continue  # the Linux generator strips CR/LF first; see below
            with self.subTest(token=token), self.assertRaises(ValueError):
                generate_linux_script(collector_ip=VALID["host"], token=token)
        # Env-file values must stay on one line, so CR/LF are removed before
        # the token is checked and embedded.
        script = generate_linux_script(collector_ip=VALID["host"], token="a\r\nb")
        self.assertIn("COLLECTOR_TOKEN='ab'", script)

    def test_placeholder_names_in_values_stay_literal(self):
        # Each token names a placeholder that is filled after the token, which
        # the old sequential substitution would have expanded inside the quotes.
        linux = generate_linux_script(collector_ip=VALID["host"], token="__SHIPPER_PY__")
        self.assertIn("COLLECTOR_TOKEN='__SHIPPER_PY__'", linux)

    @unittest.skipUnless(shutil.which("bash"), "bash is not installed")
    def test_linux_scripts_parse(self):
        for kwargs in ({}, {"token": "__SHIPPER_PY__"}, {"scheme": "https", "profile": "investigate"}):
            script = generate_linux_script(collector_ip="collector.example", **kwargs)
            result = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)


class HelperEndpointsTest(unittest.TestCase):
    PATHS = ("/api/v1/config/windows-helper", "/api/v1/config/linux-helper")
    ALL_PATHS = PATHS + ("/api/v1/config/laptop-script",)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {
            name: getattr(settings, name)
            for name in ("auth_mode", "public_url", "wef_hostname", "hostname", "ingest_token")
        }
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = auth_module.settings.auth_mode = "none"
        settings.public_url = ""
        settings.wef_hostname = ""
        settings.hostname = "eventhorizon"
        settings.ingest_token = ""
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        auth_module.settings.auth_mode = self._saved["auth_mode"]
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def get(self, path, host="testserver", **params):
        return self.client.get(path, params=params, headers={"host": host})

    def test_collector_ip_parameter_is_refused(self):
        settings.public_url = "http://192.0.2.10:8000"
        for path in self.ALL_PATHS:
            response = self.get(path, collector_ip="192.0.2.99")
            self.assertEqual(response.status_code, 400, path)
            self.assertIn("WELC_PUBLIC_URL", response.json()["detail"], path)

    def test_unset_public_url_is_a_409_whatever_the_host(self):
        for host in ("192.0.2.50:8000", "collector.lan", "127.0.0.1:8000", "testserver"):
            for path in self.ALL_PATHS:
                response = self.get(path, host=host)
                self.assertEqual(response.status_code, 409, (path, host))
                self.assertIn("WELC_PUBLIC_URL", response.json()["detail"], (path, host))

    def test_scripts_use_the_public_url_and_ignore_the_host_header(self):
        settings.public_url = "https://Collector.Example.lan"
        for host in ("attacker.example:8000", "192.0.2.50:8000", "x';Start-Process calc;'", "$(id)"):
            for path in self.ALL_PATHS:
                response = self.get(path, host=host)
                self.assertEqual(response.status_code, 200, (path, host))
                script = response.json()["script"]
                self.assertIn("https://collector.example.lan:443", script, (path, host))
                for needle in ("attacker.example", "192.0.2.50", "calc", "$(id)"):
                    self.assertNotIn(needle, script, (path, host))

    def test_windows_script_uses_the_public_url_scheme(self):
        settings.public_url = "https://collector.example.lan:8443"
        script = self.get(self.PATHS[0]).json()["script"]
        self.assertIn("$CollectorBase = 'https://collector.example.lan:8443'", script)

    def test_wef_hostname_feeds_the_wef_block(self):
        settings.public_url = "http://192.0.2.10:8000"
        settings.wef_hostname = "WEF.Example.lan"
        body = self.get(self.PATHS[0], forwarder="wef").json()
        self.assertIn("$WefHost = 'wef.example.lan'", body["script"])
        self.assertIn("$CollectorBase = 'http://192.0.2.10:8000'", body["script"])
        settings.wef_hostname = ""
        body = self.get(self.PATHS[0], forwarder="wef").json()
        self.assertIn("$WefHost = '192.0.2.10'", body["script"])

    def test_the_response_reports_the_wef_host_the_scripts_use(self):
        # The page's WEF diagnostics need the host, not the page's address.
        settings.public_url = "http://192.0.2.10:8000"
        settings.wef_hostname = "WEF.Example.lan"
        for forwarder in ("wef", "powershell"):
            body = self.get(self.PATHS[0], host="192.0.2.50:8000", forwarder=forwarder).json()
            self.assertEqual(body["wef_host"], "wef.example.lan", forwarder)
        settings.wef_hostname = ""
        body = self.get(self.PATHS[0], forwarder="wef").json()
        self.assertEqual(body["wef_host"], "192.0.2.10")
        self.assertIn("$WefHost = '" + body["wef_host"] + "'", body["script"])

    def test_bad_configuration_is_a_409(self):
        bad_urls = (
            "http://[2001:db8::1]:8000", "https://", "http://x.example:99999",
            "https://collector.example.lan/path", "https://user:pw@collector.example.lan",
            "ftp://collector.example.lan", "collector.example.lan", "https://collector.example.lan?x=1",
            "https://bad_host.example",
        )
        for public_url in bad_urls:
            settings.public_url = public_url
            for path in self.ALL_PATHS:
                response = self.get(path)
                self.assertEqual(response.status_code, 409, (path, public_url))
        settings.public_url = "http://192.0.2.10:8000"
        settings.wef_hostname = "bad host"
        for path in self.ALL_PATHS:
            self.assertEqual(self.get(path).status_code, 409, path)
        settings.wef_hostname = ""
        settings.ingest_token = "bad'token"
        for path in self.ALL_PATHS:
            # The Windows default is native WEF, which never uses the ingest
            # token; ask for an agent forwarder to exercise the token check.
            params = {"forwarder": "powershell"} if path == self.PATHS[0] else {}
            response = self.get(path, **params)
            self.assertEqual(response.status_code, 409, path)
            self.assertIn("ingest token", response.json()["detail"], path)
        # The default WEF script does not use the token, so it still renders.
        self.assertEqual(self.get(self.PATHS[0]).status_code, 200)


class EndpointConfigTest(unittest.TestCase):
    def setUp(self):
        self._saved = {name: getattr(settings, name) for name in ("public_url", "wef_hostname")}

    def tearDown(self):
        for name, value in self._saved.items():
            setattr(settings, name, value)

    def test_parse_public_url(self):
        cases = {
            "https://collector.example.lan": "https://collector.example.lan:443",
            "http://192.0.2.10:8000": "http://192.0.2.10:8000",
            "HTTP://Collector.Example.lan:8080/": "http://collector.example.lan:8080",
            " http://localhost:8000 ": "http://localhost:8000",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(parse_public_url(value).base_url, expected)

    def test_startup_validation(self):
        settings.public_url, settings.wef_hostname = "", ""
        self.assertIsNone(validate_at_startup())
        settings.public_url = "https://collector.example.lan/eh"
        with self.assertRaises(RuntimeError):
            validate_at_startup()
        settings.public_url, settings.wef_hostname = "https://collector.example.lan", "wef.lan"
        address = validate_at_startup()
        self.assertEqual((address.http.base_url, address.wef_host, address.wef_port),
                         ("https://collector.example.lan:443", "wef.lan", "5986"))


if __name__ == "__main__":
    unittest.main()
