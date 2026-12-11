"""The /stats storage estimate reads the database path through the one URL parser."""
import os
import tempfile
import unittest
from unittest import mock

from app.routers import config as config_router


class DbSizeTest(unittest.TestCase):
    def test_counts_the_database_and_its_side_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "events.db")
            for name, size in ((db, 4096), (db + "-wal", 1000), (db + "-shm", 32768)):
                with open(name, "wb") as handle:
                    handle.write(b"x" * size)
            with mock.patch.object(config_router.settings, "database_url", "sqlite+aiosqlite:///" + db):
                self.assertEqual(config_router._db_size_bytes(), 4096 + 1000 + 32768)
            with mock.patch.object(config_router.settings, "database_url", "sqlite:///" + db):
                self.assertEqual(config_router._db_size_bytes(), 4096 + 1000 + 32768)

    def test_unrecognized_url_reports_zero_instead_of_crashing(self):
        with mock.patch.object(config_router.settings, "database_url", "postgresql://example/db"):
            self.assertEqual(config_router._db_size_bytes(), 0)

    def test_missing_files_count_as_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            url = "sqlite+aiosqlite:///" + os.path.join(tmp, "absent.db")
            with mock.patch.object(config_router.settings, "database_url", url):
                self.assertEqual(config_router._db_size_bytes(), 0)


if __name__ == "__main__":
    unittest.main()
