"""Structural checks on docker-compose.yml.

Compose interpolation (``${VAR:-default}``) is left as text by the YAML
parser, so these tests read the file as written.  `docker compose config`
validates the result; these pin the decisions that keep the deployment
recoverable.
"""
import re
import tomllib
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILE = ROOT / "docker-compose.yml"

# The release the live deployment runs (OpenWEC v0.3.0, revision 0724f73).
# A moving tag would pull a newer OpenWEC on the next `docker compose pull`,
# whose database migration the previous build cannot be assumed to run on.
OPENWEC_IMAGE = (
    "ghcr.io/cea-sec/openwec@sha256:"
    "8b9733e46f49302cc366533f026945715d9f40f5c257ceaa00368fe096473ab7"
)


def load_compose() -> dict:
    return yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))


def environment(service: dict) -> dict:
    """A service's `environment:` list as a dict of uninterpolated values."""
    return dict(item.split("=", 1) for item in service.get("environment", []))


class IngestTokenTest(unittest.TestCase):
    def test_collector_and_bridge_read_the_same_token(self):
        services = load_compose()["services"]
        self.assertEqual(environment(services["eventhorizon"])["WELC_INGEST_TOKEN"], "${WELC_INGEST_TOKEN:-}")
        self.assertEqual(environment(services["tcp-bridge"])["BRIDGE_AUTH_TOKEN"], "${WELC_INGEST_TOKEN:-}")


class OpenwecImageTest(unittest.TestCase):
    def test_openwec_is_pinned_by_digest(self):
        self.assertEqual(load_compose()["services"]["openwec"]["image"], OPENWEC_IMAGE)


class OpenwecFilesTest(unittest.TestCase):
    def setUp(self):
        self.openwec = load_compose()["services"]["openwec"]

    def test_only_the_published_copies_are_mounted(self):
        volumes = self.openwec["volumes"]
        self.assertIn("${WELC_CERT_DIR_HOST:-./certs}/openwec:/certs:ro", volumes)
        self.assertNotIn("${WELC_CERT_DIR_HOST:-./certs}:/certs:ro", volumes)

    def test_openwecd_has_time_to_shut_down(self):
        self.assertEqual(self.openwec["stop_grace_period"], "20s")

    def test_openwec_verifies_client_certificates_with_the_client_ca(self):
        template = tomllib.loads((ROOT / "openwec" / "openwec.conf.toml").read_text())
        self.assertEqual(
            template["collectors"][0]["authentication"]["ca_certificate"],
            "__CERT_DIR__/client-ca.pem",
        )
        self.assertEqual(
            template["collectors"][0]["authentication"]["server_certificate"],
            "__CERT_DIR__/server-cert.pem",
        )


class BridgeDeliveryTest(unittest.TestCase):
    def setUp(self):
        self.compose = load_compose()
        self.bridge = self.compose["services"]["tcp-bridge"]

    def test_quarantine_lives_on_a_volume(self):
        self.assertIn("bridge_quarantine:/var/lib/bridge", self.bridge["volumes"])
        self.assertIn("bridge_quarantine", self.compose["volumes"])

    def test_stop_grace_outlasts_the_drain_deadline(self):
        # The bridge drains for 20 s by default; Docker's own default is 10 s.
        self.assertEqual(self.bridge["stop_grace_period"], "30s")

    def test_target_follows_the_collector_listener(self):
        env = environment(self.bridge)
        self.assertEqual(env["BRIDGE_TARGET_URL"], "${BRIDGE_TARGET_URL:-}")
        self.assertEqual(env["WELC_PORT"], "${WELC_PORT:-8000}")
        self.assertEqual(env["WELC_WEB_TLS"], "${WELC_WEB_TLS:-false}")
        self.assertEqual(env["BRIDGE_CA_FILE"], "/certs/ca.pem")
        self.assertEqual(
            env["BRIDGE_TLS_SERVER_NAME"], "${BRIDGE_TLS_SERVER_NAME:-${WELC_HOSTNAME:-eventhorizon}}"
        )

    def test_only_the_ca_certificate_is_mounted(self):
        volumes = self.bridge["volumes"]
        self.assertIn("${WELC_CERT_DIR_HOST:-./certs}/bridge:/certs:ro", volumes)
        self.assertFalse(any(v.startswith("${WELC_CERT_DIR_HOST:-./certs}:") for v in volumes))


class ProjectTest(unittest.TestCase):
    def setUp(self):
        self.compose = load_compose()
        self.services = self.compose["services"]

    def test_the_project_name_is_fixed(self):
        # Volumes no longer depend on the checkout directory's name.
        self.assertEqual(self.compose["name"], "eventhorizon")

    def test_no_fixed_container_names(self):
        for name, service in self.services.items():
            self.assertNotIn("container_name", service, name)

    def test_openwec_cannot_reach_the_collector_container(self):
        self.assertEqual(self.services["openwec"]["networks"], ["wef"])
        self.assertEqual(self.services["eventhorizon"]["networks"], ["backend"])
        self.assertEqual(sorted(self.services["tcp-bridge"]["networks"]), ["backend", "wef"])
        for name in ("wef", "backend"):
            self.assertFalse((self.compose["networks"][name] or {}).get("internal"), name)

    def test_every_service_caps_its_logs(self):
        for name, service in self.services.items():
            self.assertEqual(
                service["logging"],
                {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}},
                name,
            )

    def test_openwec_and_the_bridge_have_memory_limits(self):
        self.assertEqual(self.services["openwec"]["mem_limit"], "${WELC_OPENWEC_MEM_LIMIT:-1g}")
        self.assertEqual(self.services["tcp-bridge"]["mem_limit"], "${WELC_BRIDGE_MEM_LIMIT:-512m}")

    def test_a_recreated_bridge_restarts_openwec(self):
        dependency = self.services["openwec"]["depends_on"]["tcp-bridge"]
        self.assertEqual(dependency, {"condition": "service_started", "restart": True})

    def test_published_ports_follow_the_bind_variables(self):
        self.assertEqual(
            self.services["eventhorizon"]["ports"],
            ["${WELC_BIND_ADDRESS:-}:${WELC_PORT:-8000}:${WELC_PORT:-8000}"],
        )
        self.assertEqual(self.services["openwec"]["ports"], ["${WELC_WEF_BIND_ADDRESS:-}:5986:5986"])

    def test_the_healthcheck_is_defined_once_in_the_image(self):
        self.assertNotIn("healthcheck", self.services["eventhorizon"])
        dockerfile = (ROOT / "Dockerfile").read_text()
        [line] = [line for line in dockerfile.splitlines() if line.startswith("HEALTHCHECK")]
        self.assertIn("--start-period=60s", line)
        self.assertIn("--start-interval=", line)


class BridgeSettingsTest(unittest.TestCase):
    def test_no_env_file_and_every_bridge_setting_is_listed(self):
        bridge = load_compose()["services"]["tcp-bridge"]
        self.assertNotIn("env_file", bridge)  # it would hand the bridge every secret in .env
        read = set(re.findall(r'"(BRIDGE_[A-Z_]+)"', (ROOT / "openwec" / "bridge.py").read_text()))
        self.assertTrue(read)
        self.assertEqual(sorted(read - set(environment(bridge))), [])


class OpenwecContentLengthTest(unittest.TestCase):
    def test_requests_are_capped_well_above_the_envelope_size(self):
        server = tomllib.loads((ROOT / "openwec" / "openwec.conf.toml").read_text())
        subscription = tomllib.loads(
            (ROOT / "openwec" / "conf" / "01-eventhorizon-subscription.toml").read_text()
        )
        limit = server["collectors"][0]["max_content_length"]
        self.assertEqual(limit, 4 * 1024 * 1024)
        self.assertGreaterEqual(limit, 4 * subscription["options"]["max_envelope_size"])


if __name__ == "__main__":
    unittest.main()
