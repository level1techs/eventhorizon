"""The operator docs keep up with the compose file."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "docker-compose.yml"
CONFIGURATION = ROOT / "docs" / "CONFIGURATION.md"


class ComposeDocsTest(unittest.TestCase):
    def setUp(self):
        self.docs = CONFIGURATION.read_text(encoding="utf-8")

    def test_every_variable_compose_reads_is_documented(self):
        names = set(re.findall(r"\$\{([A-Z][A-Z0-9_]*)(?::-|\})", COMPOSE.read_text(encoding="utf-8")))
        self.assertTrue(names)
        self.assertEqual(sorted(name for name in names if f"`{name}`" not in self.docs), [])

    def test_the_upgrade_runbook_stops_the_stack_before_starting_it(self):
        down = self.docs.index("docker compose -f docker-compose.yml -p eventhorizon down")
        up = self.docs.index("docker compose -f docker-compose.yml -p eventhorizon up -d --build")
        self.assertLess(down, up)
        self.assertIn("export WELC_CERT_DIR_HOST=/", self.docs)  # an absolute path

    def test_minimum_docker_and_compose_versions_are_stated(self):
        self.assertIn("Docker Engine 25", self.docs)
        self.assertIn("Docker Compose 2.24", self.docs)

    def test_delivery_semantics_are_stated(self):
        self.assertIn("at least once", self.docs)
        self.assertIn("Volatile window", self.docs)
        self.assertIn("does not deduplicate", self.docs)


if __name__ == "__main__":
    unittest.main()
