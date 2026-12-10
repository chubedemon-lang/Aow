"""Cross-connection revocation ordering tests for synthetic sessions.

These tests exercise SQLite authorization serialization only; they are not
AOW APK login or wire-protocol tests.
"""
import os
import sqlite3
import tempfile
import threading
import unittest

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class SqliteSessionRevocationConcurrencyTests(unittest.TestCase):
    def test_revoke_all_waits_for_authorized_transaction_then_invalidates_token(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sessions.sqlite3")
            now = 1_000.0
            protected_db = sqlite3.connect(
                path, timeout=10, isolation_level=None, check_same_thread=False
            )
            self.addCleanup(protected_db.close)
            protected_store = SqliteSessionStore(
                protected_db, ttl_seconds=60, clock=lambda: now
            )
            token = protected_store.issue(7001)

            revoker_db = sqlite3.connect(
                path, timeout=10, isolation_level=None, check_same_thread=False
            )
            self.addCleanup(revoker_db.close)
            revoker_store = SqliteSessionStore(
                revoker_db, ttl_seconds=60, clock=lambda: now
            )

            begin_attempted = threading.Event()
            revoke_finished = threading.Event()
            outcome = {}

            def trace_revoker(sql):
                if sql.strip().upper() == "BEGIN IMMEDIATE":
                    begin_attempted.set()

            revoker_db.set_trace_callback(trace_revoker)

            def revoke_account():
                try:
                    outcome["count"] = revoker_store.revoke_all_for_account(7001)
                except BaseException as exc:
                    outcome["error"] = exc
                finally:
                    revoke_finished.set()

            with protected_store.authorized_transaction(token) as account_id:
                self.assertEqual(account_id, 7001)
                worker = threading.Thread(target=revoke_account)
                worker.start()
                # The trace callback runs when the independent connection
                # reaches BEGIN IMMEDIATE, not merely when its thread starts.
                self.assertTrue(begin_attempted.wait(timeout=5))
                self.assertFalse(revoke_finished.wait(timeout=0.1))

            worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            self.assertTrue(revoke_finished.is_set())
            self.assertNotIn("error", outcome)
            self.assertEqual(outcome.get("count"), 1)
            self.assertFalse(protected_db.in_transaction)
            self.assertFalse(revoker_db.in_transaction)

            with self.assertRaisesRegex(SessionError, "invalid session"):
                protected_store.resolve(token)

            self.assertEqual(
                protected_db.execute(
                    "SELECT count(*) FROM durable_sessions WHERE account_id=?",
                    (7001,),
                ).fetchone()[0],
                0,
            )


if __name__ == "__main__":
    unittest.main()
