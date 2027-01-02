"""Regression for bounded cleanup when no session has expired.

Synthetic durable-session persistence only; not APK authentication coverage.
"""
import sqlite3
import unittest

from server.sqlite_session_store import SqliteSessionStore


class SessionPurgeEmptyBatchTests(unittest.TestCase):
    def test_empty_bounded_purge_is_idempotent_and_preserves_active_session(self):
        now = [10_000.0]
        db = sqlite3.connect(":memory:", isolation_level=None)
        try:
            store = SqliteSessionStore(
                db, ttl_seconds=60, clock=lambda: now[0]
            )
            token = store.issue(731)
            self.assertEqual(store.purge_expired(batch_size=1), 0)
            self.assertEqual(store.purge_expired(batch_size=1), 0)
            self.assertEqual(store.resolve(token), 731)
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM durable_sessions"
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                store.verify_integrity(),
                {
                    "session_count": 1,
                    "active_session_count": 1,
                    "expired_session_count": 0,
                },
            )
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
