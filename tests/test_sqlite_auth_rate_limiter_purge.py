"""Regression tests for bounded authentication-bucket cleanup."""

import os
import sqlite3
import tempfile
import unittest

from server.sqlite_auth_rate_limiter import SqliteAuthRateLimiter


class SqliteAuthRateLimiterPurgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.db = sqlite3.connect(
            os.path.join(self.temp.name, "auth.sqlite3"),
            timeout=10,
            isolation_level=None,
        )
        self.addCleanup(self.db.close)
        self.now = [1_000.0]
        self.limiter = SqliteAuthRateLimiter(
            self.db,
            b"p" * 32,
            max_attempts=3,
            window_seconds=60,
            lockout_seconds=30,
            clock=lambda: self.now[0],
        )

    def test_batched_purge_is_oldest_first_and_caller_rollback_safe(self):
        self.limiter.record_failure("alice")
        self.now[0] = 1_001.0
        self.limiter.record_failure("bob")
        self.now[0] = 1_061.0

        # A caller-owned rollback must restore the bucket selected for deletion.
        self.db.execute("BEGIN IMMEDIATE")
        self.assertEqual(
            self.limiter.purge_expired_in_transaction(batch_size=1), 1
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            1,
        )
        self.db.rollback()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            2,
        )

        # Equal-time cleanup is deterministic: the oldest window is removed first.
        self.assertEqual(self.limiter.purge_expired(batch_size=1), 1)
        alice_digest = self.limiter._principal_digest("alice")
        bob_digest = self.limiter._principal_digest("bob")
        remaining = self.db.execute(
            "SELECT principal_digest FROM auth_attempt_limits"
        ).fetchall()
        self.assertEqual(remaining, [(bob_digest,)])
        self.assertNotEqual(alice_digest, bob_digest)

        # The next bounded pass removes the remaining expired bucket.
        self.assertEqual(self.limiter.purge_expired(batch_size=1), 1)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )


if __name__ == "__main__":
    unittest.main()
