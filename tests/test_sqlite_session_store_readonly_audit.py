"""Read-only SQLite audit coverage for synthetic durable sessions.

These tests exercise local persistence only, not the AOW APK login protocol.
"""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_session_store import SqliteSessionStore


class SqliteSessionStoreReadOnlyAuditTests(unittest.TestCase):
    def test_integrity_audit_succeeds_on_read_only_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sessions.sqlite3")
            writable = sqlite3.connect(path, isolation_level=None)
            store = SqliteSessionStore(
                writable, ttl_seconds=60, clock=lambda: 1_000.0
            )
            store.issue(501)
            store.issue(502, ttl_seconds=1)
            writable.close()

            readonly = sqlite3.connect(
                "file:{}?mode=ro".format(path),
                uri=True,
                isolation_level=None,
            )
            try:
                readonly_store = SqliteSessionStore(
                    readonly, ttl_seconds=60, clock=lambda: 1_001.0
                )
                self.assertEqual(
                    readonly_store.verify_integrity(),
                    {
                        "session_count": 2,
                        "active_session_count": 1,
                        "expired_session_count": 1,
                    },
                )
                self.assertFalse(readonly.in_transaction)
                self.assertEqual(
                    readonly.execute(
                        "SELECT count(*) FROM durable_sessions"
                    ).fetchone()[0],
                    2,
                )
            finally:
                readonly.close()

    def test_read_only_database_with_missing_index_is_rejected_without_write(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "incomplete.sqlite3")
            writable = sqlite3.connect(path, isolation_level=None)
            writable.execute(
                """CREATE TABLE durable_sessions (
                    token_hash BLOB PRIMARY KEY
                        CHECK(typeof(token_hash) = 'blob' AND length(token_hash) = 32),
                    account_id INTEGER NOT NULL CHECK(account_id > 0),
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL CHECK(expires_at > created_at)
                )"""
            )
            writable.close()

            readonly = sqlite3.connect(
                "file:{}?mode=ro".format(path),
                uri=True,
                isolation_level=None,
            )
            try:
                with self.assertRaisesRegex(
                    ValueError, "read-only connection cannot initialize"
                ):
                    SqliteSessionStore(readonly, clock=lambda: 1_000.0)
                self.assertFalse(readonly.in_transaction)
                self.assertEqual(
                    readonly.execute(
                        "SELECT name FROM sqlite_master "
                        "WHERE type='index' AND name='durable_sessions_expiry'"
                    ).fetchone(),
                    None,
                )
            finally:
                readonly.close()


if __name__ == "__main__":
    unittest.main()
