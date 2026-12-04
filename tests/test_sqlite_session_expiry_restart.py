"""Expiry recovery tests for synthetic durable sessions across SQLite reopen.

These tests cover local session persistence only, not the AOW APK login wire
protocol or client compatibility.
"""
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class DurableSessionExpiryRestartTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "sessions.sqlite3")
        self.now = [20_000.0]

    def connect(self):
        return sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )

    def test_expiry_is_enforced_after_database_reopen(self):
        db = self.connect()
        store = SqliteSessionStore(
            db, ttl_seconds=30, clock=lambda: self.now[0]
        )
        token = store.issue(17)
        db.close()

        self.now[0] += 31
        reopened_db = self.connect()
        self.addCleanup(reopened_db.close)
        reopened = SqliteSessionStore(
            reopened_db, ttl_seconds=30, clock=lambda: self.now[0]
        )

        report = reopened.verify_integrity()
        self.assertEqual(report["session_count"], 1)
        self.assertEqual(report["active_session_count"], 0)
        self.assertEqual(report["expired_session_count"], 1)
        with self.assertRaisesRegex(SessionError, "expired session"):
            reopened.resolve(token)
        self.assertEqual(
            reopened_db.execute(
                "SELECT COUNT(*) FROM durable_sessions"
            ).fetchone()[0],
            0,
        )


if __name__ == "__main__":
    unittest.main()
