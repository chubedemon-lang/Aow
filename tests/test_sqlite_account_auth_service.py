"""Tests for local synthetic credential verification; not APK login tests."""
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from server.sessions import SessionError
from server.sqlite_auth_rate_limiter import (
    AuthenticationRateLimited,
    SqliteAuthRateLimiter,
)
from server.sqlite_account_auth_service import (
    AccountAuthError,
    AccountCredentialAlreadyExists,
    SqliteAccountAuthService,
)


PASSWORD = "correct horse battery staple"


class HostileText(str):
    """A string subclass whose validation hooks must never execute."""

    def __len__(self):
        raise AssertionError("custom __len__ hook must not run")

    def encode(self, *args, **kwargs):
        raise AssertionError("custom encode hook must not run")

    def strip(self, *args, **kwargs):
        raise AssertionError("custom strip hook must not run")


class HostileStatus(str):
    """A status subclass whose equality hook must never execute."""

    def __eq__(self, other):
        raise AssertionError("custom status equality hook must not run")


class SqliteAccountAuthServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "accounts.sqlite3")
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(
            """CREATE TABLE accounts (
                   id INTEGER PRIMARY KEY,
                   username TEXT NOT NULL UNIQUE
               );
               INSERT INTO accounts(id, username) VALUES (1, 'alice'), (2, 'bob');"""
        )
        self.now = [10_000.0]
        self.service = SqliteAccountAuthService(
            self.db, iterations=100_000, ttl_seconds=30,
            clock=lambda: self.now[0],
        )
        self.addCleanup(self.db.close)

    def test_enrollment_stores_salt_and_digest_not_plaintext(self):
        self.service.enroll_password(1, PASSWORD)
        row = self.db.execute(
            """SELECT algorithm, iterations, salt, password_hash
               FROM account_credentials WHERE account_id = 1"""
        ).fetchone()
        self.assertEqual(row[0], "pbkdf2_sha256")
        self.assertEqual(row[1], 100_000)
        self.assertEqual(len(row[2]), 16)
        self.assertEqual(len(row[3]), 32)
        self.assertNotIn(PASSWORD.encode("utf-8"), Path(self.path).read_bytes())

    def test_disabling_account_revokes_sessions_and_blocks_login_until_enabled(self):
        self.service.enroll_password(1, PASSWORD)
        issued = self.service.authenticate_and_issue_session("alice", PASSWORD)

        self.service.disable_account(1)
        with self.assertRaises(SessionError):
            self.service.sessions.resolve(issued.token)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=1"
            ).fetchone()[0],
            0,
        )
        with self.assertRaisesRegex(AccountAuthError, "invalid credentials"):
            self.service.authenticate_and_issue_session("alice", PASSWORD)

        self.service.enable_account(1)
        # Re-enabling permits a fresh login; it never resurrects the old token.
        with self.assertRaises(SessionError):
            self.service.sessions.resolve(issued.token)
        replacement = self.service.authenticate_and_issue_session("alice", PASSWORD)
        self.assertEqual(self.service.sessions.resolve(replacement.token), 1)

    def test_disable_between_password_check_and_session_issue_blocks_login(self):
        self.service.enroll_password(1, PASSWORD)
        original_lookup = self.service._lookup_credential
        calls = [0]

        def disable_after_initial_lookup(username):
            row = original_lookup(username)
            calls[0] += 1
            if calls[0] == 1:
                self.service.disable_account(1)
            return row

        self.service._lookup_credential = disable_after_initial_lookup
        with self.assertRaisesRegex(AccountAuthError, "invalid credentials"):
            self.service.authenticate_and_issue_session("alice", PASSWORD)
        self.assertEqual(calls[0], 2)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=1"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(self.db.in_transaction)

    def test_account_status_rejects_string_subclasses_before_equality_hooks(self):
        for status in (HostileStatus("disabled"), HostileStatus("active"), None, True):
            with self.subTest(status_type=type(status).__name__):
                with self.assertRaisesRegex(ValueError, "invalid account status"):
                    self.service._set_account_status(1, status)
                self.assertFalse(self.db.in_transaction)
                self.assertEqual(
                    self.db.execute("SELECT count(*) FROM account_status").fetchone()[0],
                    0,
                )
                self.assertEqual(
                    self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
                    0,
                )

    def test_disabling_unknown_account_rolls_back_without_side_effects(self):
        with self.assertRaisesRegex(KeyError, "account not found"):
            self.service.disable_account(999)
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM account_status").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_valid_credentials_issue_a_resolvable_session(self):
        self.service.enroll_password(1, PASSWORD)
        result = self.service.authenticate_and_issue_session("alice", PASSWORD)
        self.assertEqual(result.account_id, 1)
        self.assertEqual(len(result.token), 43)
        self.assertEqual(self.service.sessions.resolve(result.token), 1)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )


    def test_session_token_is_not_in_repr_or_database(self):
        self.service.enroll_password(1, PASSWORD)
        result = self.service.authenticate_and_issue_session("alice", PASSWORD)
        self.assertNotIn(result.token, repr(result))
        self.assertNotIn(result.token.encode("ascii"), Path(self.path).read_bytes())
        stored = self.db.execute(
            "SELECT token_hash FROM durable_sessions"
        ).fetchone()[0]
        self.assertEqual(len(stored), 32)

    def test_wrong_password_and_unknown_username_share_generic_error(self):
        self.service.enroll_password(1, PASSWORD)
        messages = []
        for username, password in (
            ("alice", "incorrect password"),
            ("missing-user", PASSWORD),
            ("bob", PASSWORD),
        ):
            with self.subTest(username=username):
                with self.assertRaises(AccountAuthError) as caught:
                    self.service.authenticate_and_issue_session(username, password)
                messages.append(str(caught.exception))
        self.assertEqual(messages, ["invalid credentials"] * 3)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )


    def test_duplicate_usernames_fail_closed_without_issuing_session(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(
            """CREATE TABLE accounts (
                   id INTEGER PRIMARY KEY,
                   username TEXT NOT NULL
               );
               INSERT INTO accounts(id, username)
               VALUES (1, 'alice'), (2, 'alice');"""
        )
        service = SqliteAccountAuthService(
            connection, iterations=100_000, ttl_seconds=30,
            clock=lambda: self.now[0],
        )
        service.enroll_password(1, PASSWORD)

        with self.assertRaisesRegex(AccountAuthError, "invalid credentials"):
            service.authenticate_and_issue_session("alice", PASSWORD)
        self.assertEqual(
            connection.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_duplicate_username_added_after_precheck_is_rejected(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(
            """CREATE TABLE accounts (
                   id INTEGER PRIMARY KEY,
                   username TEXT NOT NULL
               );
               INSERT INTO accounts(id, username)
               VALUES (1, 'alice'), (2, 'bob');"""
        )
        service = SqliteAccountAuthService(
            connection, iterations=100_000, ttl_seconds=30,
            clock=lambda: self.now[0],
        )
        service.enroll_password(1, PASSWORD)
        original_lookup = service._lookup_credential
        calls = [0]

        def add_duplicate_after_first_lookup(username):
            row = original_lookup(username)
            calls[0] += 1
            if calls[0] == 1:
                connection.execute(
                    "UPDATE accounts SET username = 'alice' WHERE id = 2"
                )
            return row

        service._lookup_credential = add_duplicate_after_first_lookup
        with self.assertRaisesRegex(AccountAuthError, "invalid credentials"):
            service.authenticate_and_issue_session("alice", PASSWORD)
        self.assertEqual(calls[0], 2)
        self.assertEqual(
            connection.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_duplicate_enrollment_is_rejected_without_replacing_hash(self):
        self.service.enroll_password(1, PASSWORD)
        before = self.db.execute(
            "SELECT salt, password_hash FROM account_credentials WHERE account_id=1"
        ).fetchone()
        with self.assertRaises(AccountCredentialAlreadyExists):
            self.service.enroll_password(1, "a different long password")
        after = self.db.execute(
            "SELECT salt, password_hash FROM account_credentials WHERE account_id=1"
        ).fetchone()
        self.assertEqual(after, before)

    def test_password_policy_and_account_id_are_strict(self):
        for value in ("short", "", "x" * 1025, None, True):
            with self.subTest(password=repr(value)), self.assertRaises(ValueError):
                self.service.enroll_password(1, value)
        for value in (True, 0, -1, "1"):
            with self.subTest(account_id=value), self.assertRaises(ValueError):
                self.service.enroll_password(value, PASSWORD)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM account_credentials").fetchone()[0],
            0,
        )

    def test_unknown_account_cannot_enroll_credentials(self):
        with self.assertRaises(KeyError):
            self.service.enroll_password(999, PASSWORD)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM account_credentials").fetchone()[0],
            0,
        )

    def test_username_validation_fails_closed(self):
        self.service.enroll_password(1, PASSWORD)
        for username in ("", " alice", "alice ", "bad\x00name", None, True):
            with self.subTest(username=repr(username)), self.assertRaises(AccountAuthError):
                self.service.authenticate_and_issue_session(username, PASSWORD)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_credential_change_between_verification_and_issue_is_rejected(self):
        self.service.enroll_password(1, PASSWORD)
        original_lookup = self.service._lookup_credential
        calls = [0]

        def rotate_after_first_read(username):
            row = original_lookup(username)
            calls[0] += 1
            if calls[0] == 1:
                self.db.execute(
                    "UPDATE account_credentials SET password_hash=? WHERE account_id=1",
                    (b"z" * 32,),
                )
            return row

        self.service._lookup_credential = rotate_after_first_read
        with self.assertRaises(AccountAuthError):
            self.service.authenticate_and_issue_session("alice", PASSWORD)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_issued_session_expires_at_the_configured_boundary(self):
        self.service.enroll_password(1, PASSWORD)
        result = self.service.authenticate_and_issue_session("alice", PASSWORD)
        self.now[0] += 30
        with self.assertRaisesRegex(SessionError, "expired"):
            self.service.sessions.resolve(result.token)

    def test_constructor_rejects_missing_account_schema_without_side_effects(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        with self.assertRaisesRegex(ValueError, "accounts"):
            SqliteAccountAuthService(connection, iterations=100_000)
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertEqual(tables, set())

    def test_iteration_configuration_is_bounded(self):
        for iterations in (True, 0, 99_999, 2_000_001, 100_000.0):
            with self.subTest(iterations=iterations), self.assertRaises(ValueError):
                SqliteAccountAuthService(self.db, iterations=iterations)


    def test_text_subclasses_are_rejected_before_validation_hooks(self):
        with self.assertRaisesRegex(ValueError, "password"):
            self.service.enroll_password(1, HostileText(PASSWORD))

        with self.assertRaisesRegex(AccountAuthError, "invalid credentials"):
            self.service.authenticate_and_issue_session(
                HostileText("alice"), PASSWORD
            )

        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )


    def test_constructor_rejects_sqlite_connection_subclasses_before_hooks(self):
        class HostileConnection(sqlite3.Connection):
            @property
            def in_transaction(self):
                raise AssertionError("custom transaction-state hook must not run")

        connection = sqlite3.connect(
            ":memory:", isolation_level=None, factory=HostileConnection
        )
        try:
            with self.assertRaisesRegex(TypeError, "sqlite connection"):
                SqliteAccountAuthService(connection, iterations=100_000)
        finally:
            sqlite3.Connection.close(connection)

    def test_constructor_rejects_rate_limiter_subclasses_before_db_access(self):
        class HostileRateLimiter(SqliteAuthRateLimiter):
            def __getattribute__(self, name):
                if name == "db":
                    raise AssertionError("custom limiter db accessor must not run")
                return super().__getattribute__(name)

        hostile = object.__new__(HostileRateLimiter)
        with self.assertRaisesRegex(ValueError, "same SQLite connection"):
            SqliteAccountAuthService(
                self.db, iterations=100_000, rate_limiter=hostile
            )
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM account_credentials").fetchone()[0],
            0,
        )


    def test_enrollment_rejects_caller_transaction_before_kdf_and_preserves_it(self):
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute(
            "UPDATE accounts SET username=? WHERE id=1",
            ("alice-pending",),
        )
        try:
            with patch(
                "server.sqlite_account_auth_service.hashlib.pbkdf2_hmac",
                side_effect=AssertionError("password KDF must not run"),
            ):
                with self.assertRaisesRegex(ValueError, "active transaction"):
                    self.service.enroll_password(1, PASSWORD)
            self.assertTrue(self.db.in_transaction)
            self.assertEqual(
                self.db.execute(
                    "SELECT username FROM accounts WHERE id=1"
                ).fetchone()[0],
                "alice-pending",
            )
            self.assertEqual(
                self.db.execute(
                    "SELECT count(*) FROM account_credentials"
                ).fetchone()[0],
                0,
            )
        finally:
            self.db.rollback()
        self.assertEqual(
            self.db.execute(
                "SELECT username FROM accounts WHERE id=1"
            ).fetchone()[0],
            "alice",
        )

    def test_authentication_rejects_caller_transaction_before_lookup_or_kdf(self):
        self.service.enroll_password(1, PASSWORD)
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute(
            "UPDATE accounts SET username=? WHERE id=1",
            ("alice-pending",),
        )
        try:
            with patch.object(
                self.service,
                "_lookup_credential",
                side_effect=AssertionError("credential lookup must not run"),
            ), patch(
                "server.sqlite_account_auth_service.hashlib.pbkdf2_hmac",
                side_effect=AssertionError("password KDF must not run"),
            ):
                with self.assertRaisesRegex(ValueError, "active transaction"):
                    self.service.authenticate_and_issue_session("alice", PASSWORD)
            self.assertTrue(self.db.in_transaction)
            self.assertEqual(
                self.db.execute(
                    "SELECT username FROM accounts WHERE id=1"
                ).fetchone()[0],
                "alice-pending",
            )
            self.assertEqual(
                self.db.execute(
                    "SELECT count(*) FROM durable_sessions"
                ).fetchone()[0],
                0,
            )
        finally:
            self.db.rollback()
        self.assertEqual(
            self.db.execute(
                "SELECT username FROM accounts WHERE id=1"
            ).fetchone()[0],
            "alice",
        )



    def test_sqlite_blob_converter_subclasses_fail_closed_before_hooks(self):
        class HostileBlob(bytes):
            def __len__(self):
                raise AssertionError("custom BLOB __len__ hook must not run")

            def __bytes__(self):
                raise AssertionError("custom BLOB __bytes__ hook must not run")

        previous = sqlite3.converters.get("BLOB")
        sqlite3.register_converter("BLOB", HostileBlob)
        connection = sqlite3.connect(
            ":memory:", isolation_level=None,
            detect_types=sqlite3.PARSE_DECLTYPES,
        )
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute(
                "CREATE TABLE accounts (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE)"
            )
            connection.execute(
                "INSERT INTO accounts(id, username) VALUES (1, 'alice')"
            )
            service = SqliteAccountAuthService(
                connection, iterations=100_000, ttl_seconds=30,
                clock=lambda: self.now[0],
            )
            service.enroll_password(1, PASSWORD)

            with self.assertRaisesRegex(AccountAuthError, "invalid credentials"):
                service.authenticate_and_issue_session("alice", PASSWORD)
            self.assertEqual(
                connection.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
                0,
            )
        finally:
            connection.close()
            if previous is None:
                sqlite3.converters.pop("BLOB", None)
            else:
                sqlite3.converters["BLOB"] = previous


    def test_lockout_reached_during_password_kdf_blocks_session_issuance(self):
        import hashlib

        limiter = SqliteAuthRateLimiter(
            self.db, b"r" * 32, max_attempts=3, window_seconds=60,
            lockout_seconds=30, clock=lambda: self.now[0],
        )
        service = SqliteAccountAuthService(
            self.db, iterations=100_000, ttl_seconds=30,
            clock=lambda: self.now[0], rate_limiter=limiter,
        )
        service.enroll_password(1, PASSWORD)
        original_kdf = hashlib.pbkdf2_hmac

        def cross_lockout_during_kdf(*args, **kwargs):
            # Simulate three concurrent failed requests completing while this
            # successful request is still doing its expensive password KDF.
            for _ in range(3):
                limiter.record_failure("alice")
            return original_kdf(*args, **kwargs)

        with patch(
            "server.sqlite_account_auth_service.hashlib.pbkdf2_hmac",
            side_effect=cross_lockout_during_kdf,
        ):
            with self.assertRaises(AuthenticationRateLimited):
                service.authenticate_and_issue_session("alice", PASSWORD)

        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )
        row = self.db.execute(
            "SELECT attempt_count, blocked_until FROM auth_attempt_limits"
        ).fetchone()
        self.assertEqual(row, (3, self.now[0] + 30))
        self.assertFalse(self.db.in_transaction)



if __name__ == "__main__":
    unittest.main()
