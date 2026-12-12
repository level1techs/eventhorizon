"""Image hygiene: exact pins, a build context without secrets, version labels."""
import fnmatch
import re
import unittest
from pathlib import Path

from app import launch

ROOT = Path(__file__).resolve().parents[2]


def ignore_patterns(path: Path) -> list[str]:
    lines = path.read_text().splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def copy_sources(dockerfile: Path) -> list[str]:
    sources = []
    for line in dockerfile.read_text().splitlines():
        if line.startswith("COPY "):
            sources.extend(
                part for part in line.split()[1:-1] if not part.startswith("--")
            )
    return sources


class PinsTest(unittest.TestCase):
    def test_the_stale_root_requirements_file_is_gone(self):
        self.assertFalse((ROOT / "requirements.txt").exists())

    def test_collector_requirements_are_pinned_exactly(self):
        lines = [
            line.strip() for line in (ROOT / "backend" / "requirements.txt").read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
        self.assertTrue(lines)
        for line in lines:
            self.assertRegex(line, r"^[A-Za-z0-9_.\-\[\]]+==[0-9][^ ]*$", line)
        self.assertTrue(any(line.startswith("cryptography==") for line in lines))

    def test_bridge_installs_a_pinned_httpx(self):
        self.assertEqual((ROOT / "openwec" / "requirements-bridge.txt").read_text().split(), ["httpx==0.28.1"])
        dockerfile = (ROOT / "openwec" / "Dockerfile.bridge").read_text()
        self.assertIn("pip install --no-cache-dir -r requirements-bridge.txt", dockerfile)
        self.assertNotRegex(dockerfile, r"pip install --no-cache-dir httpx\b")


class ImageTest(unittest.TestCase):
    def test_both_images_carry_a_version_label(self):
        for dockerfile in (ROOT / "Dockerfile", ROOT / "openwec" / "Dockerfile.bridge"):
            self.assertIn('org.opencontainers.image.version="${VERSION}"', dockerfile.read_text(), dockerfile)

    def test_the_collector_context_keeps_secrets_out(self):
        patterns = ignore_patterns(ROOT / ".dockerignore")
        for required in (".git", ".env", ".env.*", "certs", "data", "**/*.pem", "**/*.key", "**/*.db"):
            self.assertIn(required, patterns)

    def test_what_the_collector_image_copies_is_not_ignored(self):
        patterns = ignore_patterns(ROOT / ".dockerignore")
        for source in copy_sources(ROOT / "Dockerfile"):
            top = source.strip("/").split("/")[0]
            for pattern in patterns:
                if "/" not in pattern:
                    self.assertFalse(fnmatch.fnmatch(top, pattern), (source, pattern))
            self.assertTrue((ROOT / source).exists(), source)

    def test_the_bridge_context_keeps_old_certificates_out(self):
        patterns = ignore_patterns(ROOT / "openwec" / ".dockerignore")
        for required in ("certs", "**/*.pem", "**/*.key", ".env", ".env.*"):
            self.assertIn(required, patterns)
        for source in copy_sources(ROOT / "openwec" / "Dockerfile.bridge"):
            self.assertTrue((ROOT / "openwec" / source).exists(), source)


class OpenwecWrapperImageTest(unittest.TestCase):
    def setUp(self):
        self.dockerfile = ROOT / "openwec" / "Dockerfile"

    def test_the_wrapper_bakes_in_the_configuration(self):
        text = self.dockerfile.read_text()
        self.assertIn("COPY openwec.conf.toml /etc/openwec.conf.toml.template", text)
        self.assertIn("COPY --chmod=0755 entrypoint.sh /usr/local/bin/openwec-entrypoint.sh", text)
        self.assertIn("COPY conf/ /etc/openwec.d/", text)
        self.assertIn('ENTRYPOINT ["/usr/local/bin/openwec-entrypoint.sh"]', text)

    def test_the_wrapper_pins_the_openwec_base_by_digest(self):
        text = self.dockerfile.read_text()
        self.assertRegex(
            text,
            r"ARG OPENWEC_IMAGE=ghcr\.io/cea-sec/openwec@sha256:[0-9a-f]{64}",
        )

    def test_what_the_wrapper_copies_is_in_the_build_context(self):
        for source in copy_sources(self.dockerfile):
            self.assertTrue((ROOT / "openwec" / source).exists(), source)


class ShutdownTest(unittest.TestCase):
    def test_compose_waits_longer_than_uvicorn(self):
        compose = (ROOT / "docker-compose.yml").read_text()
        service = compose.split("\n  eventhorizon:\n", 1)[1].split("\n  openwec:\n", 1)[0]
        grace = int(re.search(r"stop_grace_period: (\d+)s", service).group(1))
        self.assertGreater(grace, launch.GRACEFUL_SHUTDOWN_SECONDS)


if __name__ == "__main__":
    unittest.main()
