"""Regression coverage for special-file paths passed to local preflight."""
import os
from pathlib import Path
import tempfile
import unittest

from tools.server_preflight import PreflightError, inspect_synthetic_database


class SpecialDatabasePathTests(unittest.TestCase):
    def test_rejects_fifo_without_opening_or_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO creation is unavailable on this platform")

        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "database.sqlite3"
            os.mkfifo(fifo)

            with self.assertRaisesRegex(PreflightError, "database file does not exist"):
                inspect_synthetic_database(fifo)

            self.assertTrue(fifo.is_fifo())


if __name__ == "__main__":
    unittest.main()
