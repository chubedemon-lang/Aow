"""Failure-path cleanup tests for the read-only SQLite audit snapshot."""
import sqlite3
import unittest
from unittest.mock import patch

from tools.sqlite_domain_audit import DomainAuditError, _open_audit_snapshot


class _Cursor:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class _Snapshot:
    def __init__(self):
        self.closed = False

    def execute(self, sql):
        if sql == "PRAGMA foreign_keys":
            return _Cursor((1,))
        if sql == "PRAGMA trusted_schema":
            return _Cursor((0,))
        return _Cursor(None)

    def close(self):
        self.closed = True


class _Source:
    def __init__(self, backup_error=None, close_error=None):
        self.backup_error = backup_error
        self.close_error = close_error
        self.closed = False

    def backup(self, destination):
        if self.backup_error is not None:
            raise self.backup_error

    def close(self):
        self.closed = True
        if self.close_error is not None:
            raise self.close_error


class SqliteAuditSnapshotCleanupTests(unittest.TestCase):
    def test_backup_failure_closes_both_connections(self):
        source = _Source(backup_error=sqlite3.OperationalError("backup failed"))
        snapshot = _Snapshot()

        with patch(
            "tools.sqlite_domain_audit._open_read_only", return_value=source
        ), patch(
            "tools.sqlite_domain_audit.sqlite3.connect", return_value=snapshot
        ):
            with self.assertRaisesRegex(
                DomainAuditError, "database cannot be copied into audit snapshot"
            ):
                _open_audit_snapshot("unused.sqlite3")

        self.assertTrue(source.closed)
        self.assertTrue(snapshot.closed)

    def test_source_close_failure_closes_snapshot_and_fails_closed(self):
        source = _Source(close_error=sqlite3.OperationalError("close failed"))
        snapshot = _Snapshot()

        with patch(
            "tools.sqlite_domain_audit._open_read_only", return_value=source
        ), patch(
            "tools.sqlite_domain_audit.sqlite3.connect", return_value=snapshot
        ):
            with self.assertRaisesRegex(
                DomainAuditError, "SQLite domain connection could not be closed"
            ):
                _open_audit_snapshot("unused.sqlite3")

        self.assertTrue(source.closed)
        self.assertTrue(snapshot.closed)

    def test_source_close_failure_does_not_replace_active_backup_error(self):
        source = _Source(
            backup_error=sqlite3.OperationalError("backup failed"),
            close_error=sqlite3.OperationalError("close failed"),
        )
        snapshot = _Snapshot()

        with patch(
            "tools.sqlite_domain_audit._open_read_only", return_value=source
        ), patch(
            "tools.sqlite_domain_audit.sqlite3.connect", return_value=snapshot
        ):
            with self.assertRaisesRegex(
                DomainAuditError, "database cannot be copied into audit snapshot"
            ):
                _open_audit_snapshot("unused.sqlite3")

        self.assertTrue(source.closed)
        self.assertTrue(snapshot.closed)


if __name__ == "__main__":
    unittest.main()
