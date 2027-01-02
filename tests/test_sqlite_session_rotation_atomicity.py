"""Synthetic regression for transaction-local session rotation atomicity."""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_session_store import SqliteSessionStore


class SqliteSessionRotationAtomicityTests(unittest.TestCase):
    def test_failed_replacement_delete_rolls_back_only_rotation_savepoint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sessions.sqlite3")
            db = sqlite3.connect(path, isolation_level=None)
            try:
                store = SqliteSessionStore(db, ttl_seconds=60, clock=lambda: 1000.0)
                original = store.issue(42)
                db.execute(
                    "CREATE TRIGGER reject_session_rotation_delete "
                    "BEFORE DELETE ON durable_sessions "
                    "BEGIN SELECT RAISE(ABORT, 'injected rotation delete failure'); END"
                )

                db.execute("BEGIN IMMEDIATE")
                with self.assertRaisesRegex(
                    sqlite3.IntegrityError, "injected rotation delete failure"
                ):
                    store.rotate_in_transaction(original)

                # The rotation SAVEPOINT must remove its newly inserted digest
                # while leaving the caller's outer transaction usable.
                self.assertTrue(db.in_transaction)
                self.assertEqual(
                    db.execute(
                        "SELECT count(*) FROM durable_sessions"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(store.resolve_in_transaction(original), 42)

                db.execute("DROP TRIGGER reject_session_rotation_delete")
                db.rollback()
                self.assertFalse(db.in_transaction)
                self.assertEqual(store.resolve(original), 42)
                self.assertEqual(
                    db.execute(
                        "SELECT count(*) FROM durable_sessions"
                    ).fetchone()[0],
                    1,
                )
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
