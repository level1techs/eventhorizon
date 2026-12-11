"""A .env file read directly may set only known settings.

Outside compose, Settings reads .env itself and refuses a WELC_ key it does
not know, so a typo stops the start instead of being ignored. Under compose
the collector gets the file as environment variables, where unknown names
are ignored, and the image never contains a .env file.
"""
import tempfile
import unittest
from pathlib import Path

from app.config import Settings


class DotenvKeysTest(unittest.TestCase):
    def test_unknown_dotenv_keys_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            dotenv = Path(tmp) / ".env"
            dotenv.write_text("WELC_NOT_A_SETTING=1\n", encoding="ascii")
            with self.assertRaises(ValueError):
                Settings(_env_file=str(dotenv))


if __name__ == "__main__":
    unittest.main()
