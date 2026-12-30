"""Regression coverage for credential-race failures and persistent throttling.

These tests exercise the synthetic SQLite auth service only; they are not
AOW APK login or wire-protocol tests.
"""
import sqlite3
import unittest

from server.sqlite_account_auth_service import (
    AccountAuthError,
    SqliteAccountAuthService,
)
from server.sqlite_auth_rate_limiter import (
    AuthenticationRateLimited,
    SqliteAuthRateLimiter,
)


class CredentialRaceRateLimitTests(unittest.TestCase):
    def test_credential_change_race_counts_as_failed_authentication(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.execute("PRAGMA foreign_keys = ON")
        db.execute(
            "CREATE TABLE accounts (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE)"
        )
        db.execute("INSERT INTO accounts(id, username) VALUES (1, 'alice')")

        now = [10_000.0]
        limiter = SqliteAuthRateLimiter(
            db,
            b"r" * 32,
            max_attempts=1,
            window_seconds=60,
            lockout_seconds=30,
            clock=lambda: now[0],
        )
        service = SqliteAccountAuthService(
            db,
            iterations=100_000,
            ttl_seconds=30,
            clock=lambda: now[0],
            rate_limiter=limiter,
        )
        service.enroll_password(1, "correct horse battery staple")

        original_lookup = service._lookup_credential
        calls = [0]

        def rotate_credential_after_precheck(username):
            row = original_lookup(username)
            calls[0] += 1
            if calls[0] == 1:
                db.execute(
                    "UPDATE account_credentials SET password_hash=? WHERE account_id=1",
                    (b"x" * 32,),
                )
            return row

        service._lookup_credential = rotate_credential_after_precheck

        with self.assertRaisesRegex(AccountAuthError, "invalid credentials"):
            service.authenticate_and_issue_session(
                "alice", "correct horse battery staple"
            )

        self.assertEqual(calls[0], 2)
        self.assertFalse(db.in_transaction)
        self.assertEqual(
            db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )
        with self.assertRaises(AuthenticationRateLimited):
            limiter.check_allowed("alice")


if __name__ == "__main__":
    unittest.main()
