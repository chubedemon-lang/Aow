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


if __name__ == "__main__":
    unittest.main()
