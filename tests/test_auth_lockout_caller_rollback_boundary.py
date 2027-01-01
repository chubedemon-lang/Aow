"""Regression tests for caller-owned authentication lockout transactions."""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_auth_rate_limiter import SqliteAuthRateLimiter


class CallerOwnedLockoutExpiryTests(unittest.TestCase):
    def test_expired_lockout_cleanup_obeys_caller_rollback_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "auth.sqlite3")
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            self.addCleanup(db.close)
            now = [1_000.0]
            limiter = SqliteAuthRateLimiter(
                db,
                b"caller-rollback-test-secret-32bytes",
                max_attempts=3,
                window_seconds=60,
                lockout_seconds=30,
                clock=lambda: now[0],
            )

            for _ in range(limiter.max_attempts):
                limiter.record_failure("rollback-boundary-principal")

            digest = limiter._principal_digest("rollback-boundary-principal")
            self.assertEqual(
                db.execute(
                    "SELECT blocked_until FROM auth_attempt_limits "
                    "WHERE principal_digest = ?",
                    (digest,),
                ).fetchone(),
                (1_030.0,),
            )

            now[0] = 1_030.0
            db.execute("BEGIN IMMEDIATE")
            limiter.check_allowed_in_transaction("rollback-boundary-principal")

            # Expiry cleanup is visible inside the caller's transaction, but
            # the limiter must neither commit nor take ownership of rollback.
            self.assertTrue(db.in_transaction)
            self.assertIsNone(
                db.execute(
                    "SELECT 1 FROM auth_attempt_limits WHERE principal_digest = ?",
                    (digest,),
                ).fetchone()
            )
            db.rollback()

            # The caller's rollback restores the expired bucket atomically.
            self.assertFalse(db.in_transaction)
            self.assertEqual(
                db.execute(
                    "SELECT blocked_until FROM auth_attempt_limits "
                    "WHERE principal_digest = ?",
                    (digest,),
                ).fetchone(),
                (1_030.0,),
            )

            # A subsequent limiter-owned check can now remove the expired row.
            limiter.check_allowed("rollback-boundary-principal")
            self.assertIsNone(
                db.execute(
                    "SELECT 1 FROM auth_attempt_limits WHERE principal_digest = ?",
                    (digest,),
                ).fetchone()
            )


if __name__ == "__main__":
    unittest.main()
