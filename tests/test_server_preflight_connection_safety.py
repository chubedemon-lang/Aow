"""SQLite safety-mode regression tests for the read-only preflight."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from server.mock import Domain
from tools import server_preflight


class PreflightConnectionSafetyTests(unittest.TestCase):
    def test_preflight_disables_trusted_schema_and_enables_query_only(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "synthetic.sqlite3"
            Domain(database)

            statements = []
            real_connect = server_preflight.sqlite3.connect

            def traced_connect(*args, **kwargs):
                connection = real_connect(*args, **kwargs)
                connection.set_trace_callback(statements.append)
                return connection

            with patch.object(
                server_preflight.sqlite3, "connect", side_effect=traced_connect
            ):
                result = server_preflight.inspect_synthetic_database(database)

            normalized = {
                " ".join(statement.strip().lower().split())
                for statement in statements
            }
            self.assertIn("pragma trusted_schema = off", normalized)
            self.assertIn("pragma query_only = on", normalized)
            self.assertTrue(result["schema_valid"])
            self.assertEqual(result["sqlite_integrity"], "ok")


if __name__ == "__main__":
    unittest.main()
