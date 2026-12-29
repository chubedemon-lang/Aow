"""Regression tests for the durable-session integrity audit.

These tests cover local synthetic SQLite persistence only; they are not APK
login, packet, or compatibility tests.
"""
import math
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class SqliteSessionIntegrityAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "sessions.sqlite3")
        self.now = 10_000.0
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(self.db.close)
        self.store = SqliteSessionStore(
            self.db, ttl_seconds=60, clock=lambda: self.now
        )

    def test_integrity_report_counts_active_and_expired_without_mutating_rows(self):
        expired = self.store.issue(101, ttl_seconds=2)
        active = self.store.issue(102, ttl_seconds=30)
        self.now += 2

        report = self.store.verify_integrity()

        self.assertEqual(report, {
            "session_count": 2,
            "active_session_count": 1,
            "expired_session_count": 1,
        })
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions"
            ).fetchone()[0],
            2,
        )
        with self.assertRaisesRegex(SessionError, "expired"):
            self.store.resolve(expired)
        self.assertEqual(self.store.resolve(active), 102)

    def test_integrity_report_handles_empty_store(self):
        self.assertEqual(self.store.verify_integrity(), {
            "session_count": 0,
            "active_session_count": 0,
            "expired_session_count": 0,
        })
        self.assertFalse(self.db.in_transaction)

    def test_integrity_rejects_corrupt_row_and_preserves_database(self):
        token = self.store.issue(103)
        digest = self.store._digest(token)
        self.db.execute(
            "UPDATE durable_sessions SET account_id=? WHERE token_hash=?",
            (103.5, digest),
        )

        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.verify_integrity()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT account_id FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            103.5,
        )

    def test_clock_failure_rolls_back_read_snapshot(self):
        self.store.issue(104)
        self.store.clock = lambda: (_ for _ in ()).throw(
            RuntimeError("private clock detail")
        )

        with self.assertRaisesRegex(ValueError, "session clock failed"):
            self.store.verify_integrity()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions"
            ).fetchone()[0],
            1,
        )

    def test_integrity_rejects_non_finite_expiry_and_preserves_row(self):
        cases = (
            (105, float("inf")),
            (106, float("-inf")),
            (107, float("nan")),
        )
        # Corrupt-row fixtures intentionally bypass the table CHECK constraint;
        # production connections must keep this pragma disabled.
        self.db.execute("PRAGMA ignore_check_constraints = ON")
        try:
            for account_id, expiry in cases:
                token = self.store.issue(account_id)
                digest = self.store._digest(token)
                self.db.execute(
                    "UPDATE durable_sessions SET expires_at=? WHERE token_hash=?",
                    (expiry, digest),
                )

                with self.subTest(expiry=repr(expiry)):
                    with self.assertRaisesRegex(SessionError, "invalid session"):
                        self.store.verify_integrity()

                    self.assertFalse(self.db.in_transaction)
                    stored_expiry = self.db.execute(
                        "SELECT expires_at FROM durable_sessions WHERE token_hash=?",
                        (digest,),
                    ).fetchone()[0]
                    if math.isnan(expiry):
                        # SQLite normalizes bound NaN values to SQL NULL.
                        self.assertIsNone(stored_expiry)
                    else:
                        self.assertEqual(stored_expiry, expiry)
        finally:
            self.db.execute("PRAGMA ignore_check_constraints = OFF")


if __name__ == "__main__":
    unittest.main()
