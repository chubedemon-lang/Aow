"""Regression tests for SQLite connection cleanup during preflight setup."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from server.mock import Domain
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


    def test_preserves_setup_error_when_connection_close_also_fails(self):
        class FailingConnection:
            def execute(self, _sql):
                raise sqlite3.OperationalError("synthetic pragma failure")

            def close(self):
                raise sqlite3.OperationalError("synthetic close failure")

        connection = FailingConnection()
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "placeholder.sqlite3"
            database.write_bytes(b"placeholder")
            with patch(
                "tools.server_preflight.sqlite3.connect",
                return_value=connection,
            ):
                with self.assertRaisesRegex(
                    PreflightError, "cannot be opened read-only"
                ) as raised:
                    inspect_synthetic_database(database)

        self.assertIsInstance(raised.exception.__cause__, sqlite3.OperationalError)
        self.assertEqual(
            str(raised.exception.__cause__), "synthetic pragma failure"
        )


class ConnectionInspectionCleanupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = Path(self.temp.name) / "valid.sqlite3"
        Domain(self.database)

    def test_preserves_inspection_error_when_close_also_fails(self):
        real_connect = sqlite3.connect

        class FailingCloseConnection:
            def __init__(self, connection):
                self.connection = connection

            def execute(self, sql, parameters=()):
                if sql == "PRAGMA quick_check":
                    return []
                return self.connection.execute(sql, parameters)

            def close(self):
                self.connection.close()
                raise sqlite3.OperationalError("synthetic close failure")

        with patch(
            "tools.server_preflight.sqlite3.connect",
            side_effect=lambda *args, **kwargs: FailingCloseConnection(
                real_connect(*args, **kwargs)
            ),
        ):
            with self.assertRaisesRegex(
                PreflightError, "integrity check failed"
            ):
                inspect_synthetic_database(self.database)

    def test_reports_close_failure_after_successful_inspection(self):
        real_connect = sqlite3.connect
        closed_connections = []

        class FailingCloseConnection:
            def __init__(self, connection):
                self.connection = connection

            def execute(self, sql, parameters=()):
                return self.connection.execute(sql, parameters)

            def close(self):
                closed_connections.append(self.connection)
                self.connection.close()
                raise sqlite3.OperationalError("synthetic close failure")

        with patch(
            "tools.server_preflight.sqlite3.connect",
            side_effect=lambda *args, **kwargs: FailingCloseConnection(
                real_connect(*args, **kwargs)
            ),
        ):
            with self.assertRaisesRegex(
                PreflightError, "connection could not be closed"
            ) as raised:
                inspect_synthetic_database(self.database)

        self.assertIsInstance(raised.exception.__cause__, sqlite3.OperationalError)
        self.assertEqual(str(raised.exception.__cause__), "synthetic close failure")
        self.assertEqual(len(closed_connections), 1)


if __name__ == "__main__":
    unittest.main()
