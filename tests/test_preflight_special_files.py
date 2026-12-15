"""Regression coverage for special-file paths passed to local preflight."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class SpecialDatabasePathTests(unittest.TestCase):
    def test_rejects_fifo_without_opening_or_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("FIFO creation is unavailable on this platform")

        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "database.sqlite3"
            os.mkfifo(fifo)
            child = (
                "import sys; "
                "from tools.server_preflight import PreflightError, inspect_synthetic_database; "
                "try: inspect_synthetic_database(sys.argv[1])\n"
                "except PreflightError as error: print(str(error))\n"
                "else: raise SystemExit(3)"
            )
            try:
                result = subprocess.run(
                    [sys.executable, "-c", child, str(fifo)],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                self.fail("preflight blocked while inspecting a FIFO database path")

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("database file does not exist", result.stdout)
            self.assertTrue(fifo.is_fifo())


if __name__ == "__main__":
    unittest.main()
