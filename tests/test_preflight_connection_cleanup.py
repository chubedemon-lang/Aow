"""Regression tests for SQLite connection cleanup during preflight setup."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.server_preflight import PreflightError, inspect_synthetic_database


class ConnectionSetupCleanupTests(unittest.TestCase):
    def test_closes_connection_when_read_only_pragma_setup_fails(self):
        class FailingConnection:
            def __init__(self):
                self.closed = False

            def execute(self, _sql):
                raise sqlite3.OperationalError("synthetic pragma failure")

            def close(self):
                self.closed = True

        connection = FailingConnection()
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "placeholder.sqlite3"
            database.write_bytes(b"placeholder")
            with patch(
                "tools.server_preflight.sqlite3.connect",
                return_value=connection,
            ) as connect:
                with self.assertRaisesRegex(
                    PreflightError, "cannot be opened read-only"
                ):
                    inspect_synthetic_database(database)

        connect.assert_called_once()
        self.assertTrue(connection.closed)


if __name__ == "__main__":
    unittest.main()
