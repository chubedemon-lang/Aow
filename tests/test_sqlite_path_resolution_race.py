"""Regression for symlink substitution during SQLite path resolution."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.sqlite_domain_audit import DomainAuditError, _open_read_only


class SqlitePathResolutionRaceTests(unittest.TestCase):
    def test_rejects_symlink_substitution_before_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            database = root / "database.sqlite3"
            target = root / "target.sqlite3"
            sqlite3.connect(database).close()
            sqlite3.connect(target).close()

            real_resolve = Path.resolve

            def substitute_then_resolve(path, *args, **kwargs):
                if path == database:
                    database.unlink()
                    database.symlink_to(target)
                return real_resolve(path, *args, **kwargs)

            with patch.object(
                Path, "resolve", autospec=True, side_effect=substitute_then_resolve
            ):
                with self.assertRaisesRegex(
                    DomainAuditError,
                    "database file identity changed while resolving",
                ):
                    _open_read_only(database)


if __name__ == "__main__":
    unittest.main()
