"""Read-only session integrity audit regressions; not APK login tests."""
import hashlib
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class SessionIntegrityAuditReadOnlyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        path = os.path.join(self.temp.name, "sessions.sqlite3")
        self.db = sqlite3.connect(path, isolation_level=None)
        self.addCleanup(self.db.close)
        self.now = 1_000.0
        self.store = SqliteSessionStore(
            self.db, ttl_seconds=10, clock=lambda: self.now
        )

    def test_audit_does_not_purge_expired_rows_on_writable_connection(self):
        token = self.store.issue(42)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        self.now += 10

        expected = {
            "session_count": 1,
            "active_session_count": 0,
            "expired_session_count": 1,
        }
        self.assertEqual(self.store.verify_integrity(), expected)
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT token_hash FROM durable_sessions"
            ).fetchall(),
            [(digest,)],
        )

        # Repeating an audit is observational: it neither purges nor changes
        # the expired row. Expiry cleanup belongs to explicit lifecycle calls.
        self.assertEqual(self.store.verify_integrity(), expected)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)

        with self.assertRaisesRegex(SessionError, "expired"):
            self.store.resolve(token)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            0,
        )


if __name__ == "__main__":
    unittest.main()
