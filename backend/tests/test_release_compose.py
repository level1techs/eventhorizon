"""The release compose file is pull-only and needs no checkout.

`docker-compose.yml` remains the build-from-source file.  This one is what a
consumer downloads: every service names a first-party image under
ghcr.io/level1techs, nothing builds, and all state is in named volumes.  The
checks here keep a checkout path from creeping back in.
"""
import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / "docker-compose.release.yml"
PINNED = ROOT / "docker-compose.release.pinned.yml"
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
IMAGE_PREFIX = "ghcr.io/level1techs/"


def load() -> dict:
    return yaml.safe_load(RELEASE.read_text(encoding="utf-8"))


def environment(service: dict) -> dict:
    return dict(item.split("=", 1) for item in service.get("environment", []))


class ReleaseComposeTest(unittest.TestCase):
    def setUp(self):
        self.compose = load()
        self.services = self.compose["services"]

    def test_the_project_name_is_fixed(self):
        self.assertEqual(self.compose["name"], "eventhorizon")

    def test_nothing_is_built(self):
        for name, service in self.services.items():
            self.assertNotIn("build", service, name)

    def test_every_service_pulls_a_first_party_image(self):
        expected = {
            "eventhorizon": IMAGE_PREFIX + "eventhorizon:${EVENTHORIZON_VERSION:-latest}",
            "openwec": IMAGE_PREFIX + "eventhorizon-openwec:${EVENTHORIZON_VERSION:-latest}",
            "tcp-bridge": IMAGE_PREFIX + "eventhorizon-bridge:${EVENTHORIZON_VERSION:-latest}",
        }
        self.assertEqual(set(self.services), set(expected))
        for name, image in expected.items():
            self.assertEqual(self.services[name]["image"], image, name)

    def test_there_are_no_bind_mounts(self):
        declared = set(self.compose["volumes"])
        for name, service in self.services.items():
            for volume in service.get("volumes", []):
                self.assertIsInstance(volume, dict, (name, volume))
                self.assertEqual(volume["type"], "volume", (name, volume))
                self.assertIn(volume["source"], declared, (name, volume))
                self.assertTrue(volume["target"].startswith("/"), (name, volume))
                # A bind mount would be a string entry or a host path here.
                self.assertFalse(volume["source"].startswith((".", "/")), (name, volume))

    def test_the_collector_owns_the_certificate_volume(self):
        volume = self._one(self.services["eventhorizon"], "/certs")
        self.assertEqual(volume["source"], "eventhorizon_certs")
        self.assertNotIn("read_only", volume)
        self.assertNotIn("volume", volume)

    def test_openwec_sees_only_its_published_certificates(self):
        volume = self._one(self.services["openwec"], "/certs")
        self.assertEqual(volume["source"], "eventhorizon_certs")
        self.assertTrue(volume["read_only"])
        self.assertEqual(volume["volume"]["subpath"], "openwec")

    def test_the_bridge_sees_only_its_published_ca(self):
        volume = self._one(self.services["tcp-bridge"], "/certs")
        self.assertEqual(volume["source"], "eventhorizon_certs")
        self.assertTrue(volume["read_only"])
        self.assertEqual(volume["volume"]["subpath"], "bridge")

    def test_state_is_on_the_expected_volumes(self):
        self.assertEqual(self._one(self.services["eventhorizon"], "/data")["source"], "eventhorizon_data")
        self.assertEqual(
            self._one(self.services["openwec"], "/var/lib/openwec/db")["source"], "openwec_db"
        )
        self.assertEqual(
            self._one(self.services["tcp-bridge"], "/var/lib/bridge")["source"], "bridge_quarantine"
        )

    def test_volume_names_do_not_depend_on_the_directory(self):
        expected = {
            "eventhorizon_data": "eventhorizon_data",
            "eventhorizon_certs": "eventhorizon_certs",
            "openwec_db": "eventhorizon_openwec_db",
            "bridge_quarantine": "eventhorizon_bridge_quarantine",
        }
        for key, name in expected.items():
            self.assertEqual(self.compose["volumes"][key]["name"], name, key)

    def test_the_compose_healthcheck_is_not_duplicated(self):
        for name, service in self.services.items():
            self.assertNotIn("healthcheck", service, name)

    def test_the_openwec_entrypoint_comes_from_the_image(self):
        self.assertNotIn("entrypoint", self.services["openwec"])

    def test_dependencies_and_graceful_shutdown_are_kept(self):
        self.assertEqual(
            self.services["openwec"]["depends_on"]["tcp-bridge"],
            {"condition": "service_started", "restart": True},
        )
        self.assertEqual(
            self.services["openwec"]["depends_on"]["eventhorizon"]["condition"], "service_healthy"
        )
        self.assertEqual(
            self.services["tcp-bridge"]["depends_on"]["eventhorizon"]["condition"], "service_healthy"
        )
        self.assertEqual(self.services["eventhorizon"]["stop_grace_period"], "30s")
        self.assertEqual(self.services["openwec"]["stop_grace_period"], "20s")
        self.assertEqual(self.services["tcp-bridge"]["stop_grace_period"], "30s")

    def test_logging_caps_and_memory_limits_are_kept(self):
        logging = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}
        for name, service in self.services.items():
            self.assertEqual(service["logging"], logging, name)
        self.assertEqual(
            self.services["openwec"]["mem_limit"], "${WELC_OPENWEC_MEM_LIMIT:-1g}"
        )
        self.assertEqual(
            self.services["tcp-bridge"]["mem_limit"], "${WELC_BRIDGE_MEM_LIMIT:-512m}"
        )

    def test_the_two_networks_are_kept(self):
        self.assertEqual(self.services["openwec"]["networks"], ["wef"])
        self.assertEqual(self.services["eventhorizon"]["networks"], ["backend"])
        self.assertEqual(sorted(self.services["tcp-bridge"]["networks"]), ["backend", "wef"])
        for name in ("wef", "backend"):
            self.assertFalse((self.compose["networks"][name] or {}).get("internal"), name)

    def test_published_ports_follow_the_bind_variables(self):
        self.assertEqual(
            self.services["eventhorizon"]["ports"],
            ["${WELC_BIND_ADDRESS:-}:${WELC_PORT:-8000}:${WELC_PORT:-8000}"],
        )
        self.assertEqual(self.services["openwec"]["ports"], ["${WELC_WEF_BIND_ADDRESS:-}:5986:5986"])

    def test_the_consumer_environment_is_visible(self):
        env = environment(self.services["eventhorizon"])
        for name in (
            "WELC_PUBLIC_URL",
            "WELC_WEF_HOSTNAME",
            "WELC_INGEST_TOKEN",
            "WELC_ADMIN_TOKEN",
            "WELC_TLS_MODE",
            "WELC_LLM_ENDPOINT",
        ):
            self.assertIn(name, env)
        bridge = environment(self.services["tcp-bridge"])
        self.assertEqual(env["WELC_INGEST_TOKEN"], "${WELC_INGEST_TOKEN:-}")
        self.assertEqual(bridge["BRIDGE_AUTH_TOKEN"], "${WELC_INGEST_TOKEN:-}")

    def test_the_subpath_requirement_is_documented(self):
        docs = (ROOT / "docs" / "DISTRIBUTION.md").read_text(encoding="utf-8")
        self.assertIn("2.26", docs)
        self.assertIn("subpath", docs)

    def _one(self, service: dict, target: str) -> dict:
        matches = [volume for volume in service.get("volumes", []) if volume["target"] == target]
        self.assertEqual(len(matches), 1, (target, matches))
        return matches[0]


class PinnedReleaseComposeTest(unittest.TestCase):
    """The digest-pinned copy must track the release compose services."""

    def setUp(self):
        self.compose = yaml.safe_load(PINNED.read_text(encoding="utf-8"))
        self.release = load()

    def test_every_image_is_pinned_by_digest(self):
        expected = {
            "eventhorizon": "eventhorizon",
            "openwec": "eventhorizon-openwec",
            "tcp-bridge": "eventhorizon-bridge",
        }
        self.assertEqual(set(self.compose["services"]), set(expected))
        for service, repository in expected.items():
            image = self.compose["services"][service]["image"]
            self.assertRegex(
                image,
                rf"^{re.escape(IMAGE_PREFIX + repository)}@sha256:[0-9a-f]{{64}}$",
            )

    def test_the_pinned_file_has_the_same_services_and_volumes(self):
        self.assertEqual(
            set(self.compose["services"]), set(self.release["services"])
        )
        self.assertEqual(self.compose["volumes"], self.release["volumes"])
        self.assertEqual(self.compose["networks"], self.release["networks"])

    def test_the_pinned_file_documents_regeneration(self):
        text = PINNED.read_text(encoding="utf-8")
        self.assertIn("regenerate per release", text.lower())


class PublishWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding="utf-8")

    def test_it_runs_on_tags_and_by_hand(self):
        self.assertIn('tags: ["v*"]', self.text)
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn("packages: write", self.text)
        self.assertIn("id-token: write", self.text)

    def test_it_pushes_all_three_images(self):
        for image in ("eventhorizon", "eventhorizon-bridge", "eventhorizon-openwec"):
            self.assertIn(f"ghcr.io/${{{{ env.OWNER }}}}/{image}", self.text)

    def test_every_build_targets_linux_amd64_with_attestations_and_cache(self):
        self.assertEqual(self.text.count("platforms: linux/amd64"), 3)
        self.assertEqual(self.text.count("provenance: true"), 3)
        self.assertEqual(self.text.count("sbom: true"), 3)
        self.assertEqual(self.text.count("cache-from: type=gha"), 3)


if __name__ == "__main__":
    unittest.main()
