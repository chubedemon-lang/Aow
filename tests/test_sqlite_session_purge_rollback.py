"""Regression for atomic rollback when bounded session purge fails.

Synthetic SQLite persistence only; not APK authentication coverage.
"""
import sqlite3
import unittest

from server.sqlite_session_store import SqliteSessionStore


class SessionPurgeRollbackTests(unittest.TestCase):
    def test_failed_bounded_purge_preserves_rows_and_closes_transaction(self):
        now = [20_000.0]
        db = sqlite3.connect(":memory:", isolation_level=None)
        try:
            store = SqliteSessionStore(
                db, ttl_seconds=60, clock=lambda: now[0]
            )
            store.issue(91, ttl_seconds=1)
            active = store.issue(92, ttl_seconds=30)
            now[0] += 1
            db.execute(
                "CREATE TRIGGER reject_expired_session_purge "
                "BEFORE DELETE ON durable_sessions "
                "WHEN OLD.account_id = 91 "
                "BEGIN SELECT RAISE(ABORT, 'injected purge failure'); END"
            )

            with self.assertRaisesRegex(
                sqlite3.IntegrityError, "injected purge failure"
            ):
                store.purge_expired(batch_size=1)

            self.assertFalse(db.in_transaction)
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM durable_sessions"
                ).fetchone()[0],
                2,
            )
            self.assertEqual(
                db.execute(
                    "SELECT COUNT(*) FROM durable_sessions WHERE account_id=91"
                ).fetchone()[0],
                1,
            )
            self.assertEqual(store.resolve(active), 92)
        finally:
            db.close()


if __name__ == "__main__":
    unittest.main()
