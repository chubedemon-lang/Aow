"""Regression tests for durable synthetic sessions; not APK login tests."""
import hashlib
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class HostileToken(str):
    def __hash__(self):
        raise AssertionError("custom token hash must not run")

    def encode(self, *args, **kwargs):
        raise AssertionError("custom token encode must not run")


class SqliteSessionStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "sessions.sqlite3")
        self.now = 1_000.0
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.store = SqliteSessionStore(
            self.db, ttl_seconds=60, clock=lambda: self.now
        )
        self.addCleanup(self.db.close)

    def test_constructor_rejects_sqlite_connection_subclasses_before_hooks(self):
        class HostileConnection(sqlite3.Connection):
            @property
            def in_transaction(self):
                raise AssertionError("custom transaction-state hook must not run")

        connection = sqlite3.connect(":memory:", factory=HostileConnection)
        try:
            with self.assertRaisesRegex(TypeError, "sqlite connection"):
                SqliteSessionStore(connection)
        finally:
            sqlite3.Connection.close(connection)

    def test_issue_resolve_and_store_only_digest(self):
        token = self.store.issue(42)
        self.assertEqual(len(token), 43)
        self.assertEqual(self.store.resolve(token), 42)
        row = self.db.execute(
            "SELECT token_hash, account_id FROM durable_sessions"
        ).fetchone()
        self.assertEqual(row[0], hashlib.sha256(token.encode("ascii")).digest())
        self.assertNotEqual(row[0], token.encode("ascii"))
        self.assertEqual(row[1], 42)

    def test_expiry_is_enforced_at_exact_boundary(self):
        token = self.store.issue(7)
        self.now += 60
        with self.assertRaisesRegex(SessionError, "expired"):
            self.store.resolve(token)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_purge_expired_keeps_active_sessions(self):
        expired = self.store.issue(1, ttl_seconds=2)
        active = self.store.issue(2, ttl_seconds=20)
        self.now += 2
        self.assertEqual(self.store.purge_expired(), 1)
        self.assertEqual(self.store.resolve(active), 2)
        with self.assertRaises(SessionError):
            self.store.resolve(expired)

    def test_purge_expired_supports_repeatable_bounded_batches(self):
        oldest = self.store.issue(10, ttl_seconds=1)
        middle = self.store.issue(11, ttl_seconds=2)
        newest = self.store.issue(12, ttl_seconds=3)
        active = self.store.issue(13, ttl_seconds=20)
        self.now += 3

        self.assertEqual(self.store.purge_expired(batch_size=2), 2)
        remaining = {
            row[0] for row in self.db.execute(
                "SELECT token_hash FROM durable_sessions"
            ).fetchall()
        }
        self.assertEqual(
            remaining,
            {
                hashlib.sha256(newest.encode("ascii")).digest(),
                hashlib.sha256(active.encode("ascii")).digest(),
            },
        )
        self.assertEqual(self.store.purge_expired(batch_size=2), 1)
        self.assertEqual(self.store.resolve(active), 13)
        for token in (oldest, middle, newest):
            with self.subTest(token_digest=hashlib.sha256(token.encode()).hexdigest()[:8]):
                with self.assertRaises(SessionError):
                    self.store.resolve(token)

    def test_purge_expired_breaks_equal_expiry_ties_by_token_digest(self):
        tokens = [self.store.issue(account_id, ttl_seconds=5)
                  for account_id in (21, 22, 23, 24)]
        digests = sorted(
            hashlib.sha256(token.encode("ascii")).digest()
            for token in tokens
        )
        self.now += 5

        self.assertEqual(self.store.purge_expired(batch_size=2), 2)
        remaining = {
            row[0] for row in self.db.execute(
                "SELECT token_hash FROM durable_sessions"
            ).fetchall()
        }
        self.assertEqual(remaining, set(digests[2:]))

        self.assertEqual(self.store.purge_expired(batch_size=2), 2)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(self.db.in_transaction)

    def test_purge_expired_rejects_invalid_batch_sizes_without_mutation(self):
        expired = self.store.issue(14, ttl_seconds=1)
        self.now += 1
        for batch_size in (True, 0, -1, 1.5, "1", 10_001):
            with self.subTest(batch_size=batch_size):
                with self.assertRaisesRegex(ValueError, "batch size"):
                    self.store.purge_expired(batch_size=batch_size)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)
        with self.assertRaises(SessionError):
            self.store.resolve(expired)

    def test_resolve_in_transaction_requires_caller_transaction(self):
        token = self.store.issue(77)
        with self.assertRaisesRegex(ValueError, "transaction"):
            self.store.resolve_in_transaction(token)

        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertEqual(self.store.resolve_in_transaction(token), 77)
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_resolve_in_transaction_rejects_expired_and_revoked_tokens(self):
        expired = self.store.issue(78, ttl_seconds=2)
        revoked = self.store.issue(79)
        self.assertTrue(self.store.revoke(revoked))
        self.now += 2

        self.db.execute("BEGIN IMMEDIATE")
        try:
            with self.assertRaisesRegex(SessionError, "expired"):
                self.store.resolve_in_transaction(expired)
            with self.assertRaisesRegex(SessionError, "invalid"):
                self.store.resolve_in_transaction(revoked)
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_resolve_rejects_fractional_stored_account_id(self):
        token = self.store.issue(42)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        self.db.execute(
            "UPDATE durable_sessions SET account_id=? WHERE token_hash=?",
            (42.5, digest),
        )

        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(token)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT account_id FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            42.5,
        )

    def test_resolve_rejects_expiry_beyond_maximum_ttl(self):
        token = self.store.issue(43)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        self.db.execute(
            "UPDATE durable_sessions SET expires_at=? WHERE token_hash=?",
            (1e300, digest),
        )

        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(token)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT expires_at FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            1e300,
        )

    def test_resolve_rejects_future_dated_session_after_clock_moves_backwards(self):
        token = self.store.issue(45)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        created_at = self.now + 1
        expires_at = created_at + 60
        self.db.execute(
            "UPDATE durable_sessions SET created_at=?, expires_at=? WHERE token_hash=?",
            (created_at, expires_at, digest),
        )
        self.now -= 1

        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(token)
        self.assertFalse(self.db.in_transaction)

        stored = self.db.execute(
            "SELECT created_at, expires_at FROM durable_sessions WHERE token_hash=?",
            (digest,),
        ).fetchone()
        self.assertEqual(stored, (created_at, expires_at))

        self.db.execute("BEGIN IMMEDIATE")
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve_in_transaction(token)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)

        stored_after = self.db.execute(
            "SELECT created_at, expires_at FROM durable_sessions WHERE token_hash=?",
            (digest,),
        ).fetchone()
        self.assertEqual(stored_after, (created_at, expires_at))

    def test_in_transaction_resolve_rejects_corrupt_row_without_taking_over_transaction(self):
        token = self.store.issue(44)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        self.db.execute(
            "UPDATE durable_sessions SET account_id=? WHERE token_hash=?",
            (44.5, digest),
        )
        self.db.execute("BEGIN IMMEDIATE")
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve_in_transaction(token)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)

    def test_revoke_is_idempotent(self):
        token = self.store.issue(9)
        self.assertTrue(self.store.revoke(token))
        self.assertFalse(self.store.revoke(token))
        with self.assertRaises(SessionError):
            self.store.resolve(token)

    def test_expired_session_stays_expired_after_store_reopen(self):
        token = self.store.issue(46)
        self.now += 60

        self.db.close()
        reopened = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(reopened.close)
        store = SqliteSessionStore(
            reopened, ttl_seconds=60, clock=lambda: self.now
        )

        with self.assertRaisesRegex(SessionError, "expired"):
            store.resolve(token)
        self.assertFalse(reopened.in_transaction)
        self.assertEqual(
            reopened.execute(
                "SELECT count(*) FROM durable_sessions"
            ).fetchone()[0],
            0,
        )

    def test_session_survives_store_reopen(self):
        token = self.store.issue(12)
        self.db.close()
        reopened = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(reopened.close)
        store = SqliteSessionStore(reopened, ttl_seconds=60, clock=lambda: self.now)
        self.assertEqual(store.resolve(token), 12)

    def test_invalid_inputs_do_not_create_rows(self):
        for account_id in (True, 0, -1, "1", 2**63):
            with self.subTest(account_id=account_id), self.assertRaises(ValueError):
                self.store.issue(account_id)
        for ttl in (True, 0, -1, 31_536_001, 1.5):
            with self.subTest(ttl=ttl), self.assertRaises(ValueError):
                self.store.issue(1, ttl_seconds=ttl)
        for token in (None, "", "x" * 43, "not.a.token", "é" * 43):
            with self.subTest(token=token), self.assertRaises(SessionError):
                self.store.resolve(token)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_rejects_str_subclasses_before_custom_encode_hooks(self):
        token = self.store.issue(90)
        hostile = HostileToken(token)

        with self.assertRaises(SessionError):
            self.store.resolve(hostile)
        with self.assertRaises(SessionError):
            self.store.revoke(hostile)
        with self.assertRaises(SessionError):
            with self.store.authorized_transaction(hostile):
                self.fail("invalid token must not enter the authorized transaction")

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(token), 90)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )

    def test_constructor_rejects_non_callable_clock_before_schema_changes(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        try:
            with self.assertRaisesRegex(ValueError, "clock must be callable"):
                SqliteSessionStore(connection, clock=123)
            tables = {
                row[0] for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            self.assertNotIn("durable_sessions", tables)
        finally:
            connection.close()

    def test_clock_exceptions_fail_closed_and_release_public_transactions(self):
        token = self.store.issue(91)

        def broken_clock():
            raise RuntimeError("private clock detail")

        self.store.clock = broken_clock
        operations = (
            lambda: self.store.issue(92),
            lambda: self.store.resolve(token),
            lambda: self.store.purge_expired(),
        )
        for operation in operations:
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(ValueError, "session clock failed") as raised:
                    operation()
                self.assertIsNone(raised.exception.__cause__)
                self.assertTrue(raised.exception.__suppress_context__)
                self.assertFalse(self.db.in_transaction)

        self.store.clock = lambda: self.now
        self.assertEqual(self.store.resolve(token), 91)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )

    def test_clock_failure_preserves_caller_owned_transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        self.store.clock = lambda: (_ for _ in ()).throw(RuntimeError("clock offline"))
        with self.assertRaisesRegex(ValueError, "session clock failed"):
            self.store.issue_in_transaction(93)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)

    def test_clock_must_be_finite_epoch_value(self):
        for value in (True, -1, float("nan"), float("inf"), "100", 10**1000):
            store = SqliteSessionStore(self.db, clock=lambda value=value: value)
            with self.subTest(value=str(value)[:20]), self.assertRaises(ValueError):
                store.issue(1)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_clock_rejects_numeric_subclasses_before_float_hooks(self):
        class HostileInt(int):
            def __float__(self):
                raise AssertionError("custom int __float__ must not run")

        class HostileFloat(float):
            def __float__(self):
                raise AssertionError("custom float __float__ must not run")

        for value in (HostileInt(1000), HostileFloat(1000.0)):
            store = SqliteSessionStore(self.db, clock=lambda value=value: value)
            with self.subTest(value_type=type(value).__name__):
                with self.assertRaisesRegex(
                    ValueError, "finite non-negative epoch time"
                ):
                    store.issue(1)
                self.assertFalse(self.db.in_transaction)

        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_issue_rejects_finite_clock_values_that_cannot_represent_expiry(self):
        for value in (1e20, float.fromhex("0x1.fffffffffffffp+1023")):
            store = SqliteSessionStore(self.db, clock=lambda value=value: value)
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "expiry"):
                store.issue(51)
            self.assertFalse(self.db.in_transaction)
            self.assertEqual(
                self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
                0,
            )

    def test_issue_in_transaction_preserves_caller_transaction_on_unrepresentable_expiry(self):
        self.store.clock = lambda: 1e20
        self.db.execute("BEGIN IMMEDIATE")
        with self.assertRaisesRegex(ValueError, "expiry"):
            self.store.issue_in_transaction(52)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )
        self.db.rollback()

    def test_constructor_does_not_commit_callers_transaction(self):
        self.db.execute("CREATE TABLE caller_work (value INTEGER)")
        self.db.commit()
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO caller_work VALUES (1)")
        with self.assertRaises(ValueError):
            SqliteSessionStore(self.db)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM caller_work").fetchone()[0],
            0,
        )

    def test_concurrent_revoke_has_one_winner(self):
        token = self.store.issue(33)
        barrier = threading.Barrier(8)

        def revoke_once():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                store = SqliteSessionStore(
                    connection, ttl_seconds=60, clock=lambda: self.now
                )
                barrier.wait(timeout=5)
                return store.revoke(token)
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: revoke_once(), range(8)))
        self.assertEqual(sum(results), 1)
        with self.assertRaises(SessionError):
            self.store.resolve(token)


    def test_authorized_transaction_commits_protected_state(self):
        token = self.store.issue(81)
        self.db.execute(
            "CREATE TABLE protected_state (account_id INTEGER NOT NULL, value TEXT NOT NULL)"
        )

        with self.store.authorized_transaction(token) as account_id:
            self.assertEqual(account_id, 81)
            self.db.execute(
                "INSERT INTO protected_state(account_id, value) VALUES (?, ?)",
                (account_id, "committed"),
            )

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT account_id, value FROM protected_state").fetchone(),
            (81, "committed"),
        )

    def test_authorized_transaction_rolls_back_protected_state_on_error(self):
        token = self.store.issue(82)
        self.db.execute(
            "CREATE TABLE protected_state (account_id INTEGER NOT NULL, value TEXT NOT NULL)"
        )

        with self.assertRaisesRegex(RuntimeError, "abort protected operation"):
            with self.store.authorized_transaction(token) as account_id:
                self.db.execute(
                    "INSERT INTO protected_state(account_id, value) VALUES (?, ?)",
                    (account_id, "must-rollback"),
                )
                raise RuntimeError("abort protected operation")

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM protected_state").fetchone()[0],
            0,
        )

    def test_authorized_transaction_rejects_expired_or_revoked_tokens(self):
        expired = self.store.issue(83, ttl_seconds=2)
        revoked = self.store.issue(84)
        self.assertTrue(self.store.revoke(revoked))
        self.now += 2

        for token in (expired, revoked):
            with self.subTest(token_hash=hashlib.sha256(token.encode()).hexdigest()[:8]):
                with self.assertRaises(SessionError):
                    with self.store.authorized_transaction(token):
                        self.fail("unauthorized transaction must not yield")
                self.assertFalse(self.db.in_transaction)

    def test_authorized_transaction_does_not_take_over_caller_transaction(self):
        token = self.store.issue(85)
        self.db.execute("CREATE TABLE caller_state (value INTEGER)")
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO caller_state VALUES (1)")

        with self.assertRaisesRegex(ValueError, "active transaction"):
            with self.store.authorized_transaction(token):
                self.fail("must not enter caller-owned transaction")

        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM caller_state").fetchone()[0],
            0,
        )

    def test_authorized_transaction_holds_write_lock_against_revocation(self):
        token = self.store.issue(86)
        second_connection = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(second_connection.close)
        second_store = SqliteSessionStore(
            second_connection, ttl_seconds=60, clock=lambda: self.now
        )
        # Make lock contention fail immediately and deterministically.
        second_connection.execute("PRAGMA busy_timeout = 0")
        self.db.execute(
            "CREATE TABLE protected_state (account_id INTEGER NOT NULL, value TEXT NOT NULL)"
        )

        with self.store.authorized_transaction(token) as account_id:
            self.assertEqual(account_id, 86)
            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                second_store.revoke(token)
            self.assertTrue(self.db.in_transaction)
            self.db.execute(
                "INSERT INTO protected_state(account_id, value) VALUES (?, ?)",
                (account_id, "authorized-before-revoke"),
            )

        # Once the protected operation commits, revocation can acquire the lock.
        self.assertTrue(second_store.revoke(token))
        self.assertEqual(
            self.db.execute(
                "SELECT value FROM protected_state WHERE account_id=86"
            ).fetchone()[0],
            "authorized-before-revoke",
        )
        with self.assertRaises(SessionError):
            self.store.resolve(token)

    def test_issue_in_transaction_requires_caller_transaction(self):
        with self.assertRaisesRegex(ValueError, "transaction"):
            self.store.issue_in_transaction(44)

    def test_issue_in_transaction_joins_and_respects_caller_rollback(self):
        self.db.execute("BEGIN IMMEDIATE")
        token = self.store.issue_in_transaction(45)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        with self.assertRaises(SessionError):
            self.store.resolve(token)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            0,
        )

    def test_issue_in_transaction_is_committed_by_caller(self):
        self.db.execute("BEGIN IMMEDIATE")
        token = self.store.issue_in_transaction(46, ttl_seconds=10)
        self.db.commit()
        self.assertEqual(self.store.resolve(token), 46)


    def test_revoke_all_for_account_removes_every_session_and_preserves_other_accounts(self):
        first = self.store.issue(91)
        second = self.store.issue(91)
        other = self.store.issue(92)

        self.assertEqual(self.store.revoke_all_for_account(91), 2)
        self.assertEqual(self.store.revoke_all_for_account(91), 0)
        self.assertEqual(self.store.resolve(other), 92)
        for token in (first, second):
            with self.subTest(token_hash=hashlib.sha256(token.encode()).hexdigest()[:8]):
                with self.assertRaises(SessionError):
                    self.store.resolve(token)

    def test_revoke_all_for_account_rejects_invalid_ids_without_mutation(self):
        token = self.store.issue(93)
        for account_id in (True, 0, -1, 1.5, "93", 2**63):
            with self.subTest(account_id=account_id), self.assertRaisesRegex(
                ValueError, "account id"
            ):
                self.store.revoke_all_for_account(account_id)
        self.assertEqual(self.store.resolve(token), 93)
        self.assertFalse(self.db.in_transaction)

    def test_revoke_all_for_account_serializes_with_authorized_transaction(self):
        token = self.store.issue(94)
        second_connection = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(second_connection.close)
        second_store = SqliteSessionStore(
            second_connection, ttl_seconds=60, clock=lambda: self.now
        )
        second_connection.execute("PRAGMA busy_timeout = 0")

        with self.store.authorized_transaction(token) as account_id:
            self.assertEqual(account_id, 94)
            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                second_store.revoke_all_for_account(94)
            self.assertTrue(self.db.in_transaction)

        self.assertEqual(second_store.revoke_all_for_account(94), 1)
        with self.assertRaises(SessionError):
            self.store.resolve(token)
        self.assertFalse(self.db.in_transaction)




    def test_verify_integrity_counts_expired_sessions_without_mutating_them(self):
        active = self.store.issue(101)
        expired = self.store.issue(102, ttl_seconds=1)
        self.now += 1

        self.assertEqual(
            self.store.verify_integrity(),
            {
                "session_count": 2,
                "active_session_count": 1,
                "expired_session_count": 1,
            },
        )
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            2,
        )
        self.assertEqual(self.store.resolve(active), 101)
        with self.assertRaises(SessionError):
            self.store.resolve(expired)

    def test_verify_integrity_normalizes_quick_check_sqlite_errors(self):
        token = self.store.issue(104)
        digest = hashlib.sha256(token.encode("ascii")).digest()

        def deny_quick_check(action, argument1, argument2, database_name, trigger_name):
            if action == sqlite3.SQLITE_PRAGMA and argument1 == "quick_check":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        self.db.set_authorizer(deny_quick_check)
        try:
            with self.assertRaisesRegex(SessionError, "invalid session store"):
                self.store.verify_integrity()
        finally:
            self.db.set_authorizer(None)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            1,
        )


    def test_verify_integrity_rejects_future_dated_session_without_mutating_it(self):
        token = self.store.issue(103)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        created_at = self.now + 1
        expires_at = created_at + 60
        self.db.execute(
            "UPDATE durable_sessions SET created_at=?, expires_at=? WHERE token_hash=?",
            (created_at, expires_at, digest),
        )

        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.verify_integrity()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT created_at, expires_at FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone(),
            (created_at, expires_at),
        )

    def test_constructor_rejects_disabled_check_constraints_without_schema_changes(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute("PRAGMA ignore_check_constraints = ON")

        with self.assertRaisesRegex(ValueError, "CHECK constraints are disabled"):
            SqliteSessionStore(connection, clock=lambda: self.now)

        self.assertFalse(connection.in_transaction)
        self.assertEqual(
            connection.execute("PRAGMA ignore_check_constraints").fetchone(),
            (1,),
        )
        self.assertIsNone(connection.execute(
            "SELECT 1 FROM sqlite_master WHERE name='durable_sessions'"
        ).fetchone())

    def test_constructor_rejects_same_column_schema_missing_check_constraints(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.executescript(
            """CREATE TABLE durable_sessions (
                   token_hash BLOB PRIMARY KEY,
                   account_id INTEGER NOT NULL,
                   created_at REAL NOT NULL,
                   expires_at REAL NOT NULL
               );
               CREATE INDEX durable_sessions_expiry
                   ON durable_sessions(expires_at);"""
        )

        with self.assertRaisesRegex(
            ValueError, "missing required durable session CHECK constraint"
        ):
            SqliteSessionStore(connection, clock=lambda: self.now)

        self.assertFalse(connection.in_transaction)
        self.assertEqual(
            connection.execute(
                "SELECT type, name FROM sqlite_master "
                "WHERE name IN ('durable_sessions', 'durable_sessions_expiry') "
                "ORDER BY name"
            ).fetchall(),
            [
                ("table", "durable_sessions"),
                ("index", "durable_sessions_expiry"),
            ],
        )

    def test_integrity_audit_rejects_disabled_check_constraints_without_mutation(self):
        token = self.store.issue(104)
        digest = hashlib.sha256(token.encode("ascii")).digest()
        connection = self.db
        connection.execute("PRAGMA ignore_check_constraints = ON")

        with self.assertRaisesRegex(SessionError, "invalid session store"):
            self.store.verify_integrity()

        self.assertFalse(connection.in_transaction)
        self.assertEqual(
            connection.execute(
                "SELECT token_hash, account_id FROM durable_sessions "
                "WHERE token_hash=?",
                (digest,),
            ).fetchone(),
            (digest, 104),
        )
        connection.execute("PRAGMA ignore_check_constraints = OFF")
        self.assertEqual(self.store.resolve(token), 104)

    def _make_legacy_session_store(self, connection):
        """Create a store, then replace its schema with a deliberately legacy table."""
        store = SqliteSessionStore(connection, clock=lambda: self.now)
        connection.execute("DROP INDEX durable_sessions_expiry")
        connection.execute("DROP TABLE durable_sessions")
        connection.execute(
            "CREATE TABLE durable_sessions "
            "(token_hash, account_id, created_at, expires_at)"
        )
        return store

    def test_verify_integrity_rejects_non_blob_or_wrong_length_token_hash(self):
        legacy = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(legacy.close)
        store = self._make_legacy_session_store(legacy)
        legacy.execute(
            "INSERT INTO durable_sessions VALUES (?, ?, ?, ?)",
            ("x" * 32, 1, 1_000.0, 1_060.0),
        )

        with self.assertRaisesRegex(SessionError, "session store"):
            store.verify_integrity()
        self.assertFalse(legacy.in_transaction)

    def test_verify_integrity_rejects_corrupt_legacy_identity_and_expiry_rows(self):
        corrupt_rows = (
            (b"x" * 32, 1.5, 1_000.0, 1_060.0),
            (b"x" * 32, 1, float("inf"), 1_060.0),
            (b"x" * 32, 1, 1_000.0, 1_000.0),
            (b"x" * 32, 1, 1_000.0, 1_000.0 + 31_536_001),
        )
        for row in corrupt_rows:
            with self.subTest(row=row):
                legacy = sqlite3.connect(":memory:", isolation_level=None)
                self.addCleanup(legacy.close)
                store = self._make_legacy_session_store(legacy)
                legacy.execute(
                    "INSERT INTO durable_sessions VALUES (?, ?, ?, ?)", row
                )
                with self.assertRaisesRegex(SessionError, "invalid session"):
                    store.verify_integrity()
                self.assertFalse(legacy.in_transaction)

    def test_verify_integrity_rejects_active_caller_transaction_without_taking_it_over(self):
        self.db.execute("CREATE TABLE caller_state (value INTEGER)")
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO caller_state VALUES (1)")

        with self.assertRaisesRegex(ValueError, "active transaction"):
            self.store.verify_integrity()

        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM caller_state").fetchone()[0],
            0,
        )

    def test_verify_integrity_uses_one_wal_snapshot_during_concurrent_issue(self):
        self.db.execute("PRAGMA journal_mode = WAL").fetchone()
        self.store.issue(111)
        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(second_db.close)
        second_store = SqliteSessionStore(
            second_db, ttl_seconds=60, clock=lambda: self.now
        )

        audit_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(audit_db.close)
        audit_store = SqliteSessionStore(
            audit_db, ttl_seconds=60, clock=lambda: self.now
        )
        snapshot_ready = threading.Event()
        resume_audit = threading.Event()
        original_validate = audit_store._validated_stored_session_row

        def pause_during_snapshot_scan(row, now=None):
            snapshot_ready.set()
            if not resume_audit.wait(timeout=5):
                raise RuntimeError("timed out waiting to resume session audit")
            return original_validate(row, now)

        audit_store._validated_stored_session_row = pause_during_snapshot_scan
        results = []
        errors = []

        def run_audit():
            try:
                results.append(audit_store.verify_integrity())
            except BaseException as exc:
                errors.append(exc)

        worker = threading.Thread(target=run_audit)
        worker.start()
        try:
            self.assertTrue(snapshot_ready.wait(timeout=5))
            second_store.issue(112)
        finally:
            resume_audit.set()
            worker.join(timeout=5)

        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(
            results,
            [{
                "session_count": 1,
                "active_session_count": 1,
                "expired_session_count": 0,
            }],
        )
        audit_store._validated_stored_session_row = original_validate
        self.assertEqual(
            audit_store.verify_integrity(),
            {
                "session_count": 2,
                "active_session_count": 2,
                "expired_session_count": 0,
            },
        )


    def test_verify_integrity_rejects_duplicate_legacy_token_digests(self):
        legacy = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(legacy.close)
        store = self._make_legacy_session_store(legacy)
        digest = b"d" * 32
        legacy.executemany(
            "INSERT INTO durable_sessions VALUES (?, ?, ?, ?)",
            (
                (digest, 201, 1_000.0, 1_060.0),
                (digest, 202, 1_000.0, 1_060.0),
            ),
        )

        with self.assertRaisesRegex(SessionError, "invalid session store"):
            store.verify_integrity()
        self.assertFalse(legacy.in_transaction)
        self.assertEqual(
            legacy.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            2,
        )


    def _assert_self_managed_operation_rejects_caller_transaction(self, operation):
        self.db.execute("CREATE TABLE caller_state (value INTEGER NOT NULL)")
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO caller_state VALUES (1)")

        with self.assertRaisesRegex(ValueError, "active transaction"):
            operation()

        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_state").fetchone(),
            (1,),
        )
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM caller_state").fetchone()[0],
            0,
        )

    def test_issue_rejects_caller_owned_transaction_without_taking_it_over(self):
        self._assert_self_managed_operation_rejects_caller_transaction(
            lambda: self.store.issue(301)
        )

    def test_resolve_rejects_caller_owned_transaction_without_taking_it_over(self):
        token = self.store.issue(302)
        self._assert_self_managed_operation_rejects_caller_transaction(
            lambda: self.store.resolve(token)
        )

    def test_revoke_rejects_caller_owned_transaction_without_taking_it_over(self):
        token = self.store.issue(303)
        self._assert_self_managed_operation_rejects_caller_transaction(
            lambda: self.store.revoke(token)
        )

    def test_revoke_all_rejects_caller_owned_transaction_without_taking_it_over(self):
        self.store.issue(304)
        self._assert_self_managed_operation_rejects_caller_transaction(
            lambda: self.store.revoke_all_for_account(304)
        )

    def test_purge_rejects_caller_owned_transaction_without_taking_it_over(self):
        self.store.issue(305)
        self._assert_self_managed_operation_rejects_caller_transaction(
            lambda: self.store.purge_expired(batch_size=1)
        )


    def test_constructor_rejects_incompatible_existing_table_before_creating_index(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(
            """CREATE TABLE durable_sessions (
                token_hash TEXT PRIMARY KEY,
                account_id INTEGER NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )"""
        )

        with self.assertRaisesRegex(ValueError, "incompatible durable session schema"):
            SqliteSessionStore(connection, clock=lambda: self.now)

        self.assertFalse(connection.in_transaction)
        self.assertIsNone(connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='index' AND name='durable_sessions_expiry'"
        ).fetchone())

    def test_constructor_rolls_back_new_table_when_expiry_index_name_is_owned_elsewhere(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute("CREATE TABLE unrelated (value INTEGER)")
        connection.execute(
            "CREATE INDEX durable_sessions_expiry ON unrelated(value)"
        )

        with self.assertRaisesRegex(
            ValueError, "incompatible durable session expiry index"
        ):
            SqliteSessionStore(connection, clock=lambda: self.now)

        self.assertFalse(connection.in_transaction)
        self.assertIsNone(connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='table' AND name='durable_sessions'"
        ).fetchone())
        self.assertEqual(
            connection.execute(
                "SELECT type, tbl_name FROM sqlite_master "
                "WHERE name='durable_sessions_expiry'"
            ).fetchone(),
            ("index", "unrelated"),
        )

    def test_constructor_reuses_valid_schema_without_waiting_for_writer_lock(self):
        token = self.store.issue(401)
        second = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        self.addCleanup(second.close)
        started = threading.Event()
        finished = threading.Event()
        outcome = {}

        def construct_store():
            started.set()
            try:
                outcome["store"] = SqliteSessionStore(
                    second, ttl_seconds=60, clock=lambda: self.now
                )
            except BaseException as exc:
                outcome["error"] = exc
            finally:
                finished.set()

        worker = threading.Thread(target=construct_store)
        with self.store.authorized_transaction(token) as account_id:
            self.assertEqual(account_id, 401)
            worker.start()
            self.assertTrue(started.wait(1))
            completed_while_writer_lock_held = finished.wait(0.5)

        worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertTrue(completed_while_writer_lock_held)
        self.assertNotIn("error", outcome)
        self.assertEqual(outcome["store"].resolve(token), 401)

    def test_constructor_creates_missing_expiry_index(self):
        self.db.execute("DROP INDEX durable_sessions_expiry")
        self.assertFalse(self.db.in_transaction)

        reopened = SqliteSessionStore(
            self.db, ttl_seconds=60, clock=lambda: self.now
        )

        self.assertIsInstance(reopened, SqliteSessionStore)
        self.assertEqual(
            tuple(row[2] for row in self.db.execute(
                "PRAGMA index_info(durable_sessions_expiry)"
            ).fetchall()),
            ("expires_at",),
        )
        self.assertFalse(self.db.in_transaction)

    def test_constructor_rejects_missing_check_constraints_when_expiry_index_is_missing(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(
            """CREATE TABLE durable_sessions (
                token_hash BLOB PRIMARY KEY,
                account_id INTEGER NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )"""
        )

        with self.assertRaisesRegex(
            ValueError, "missing required durable session CHECK constraint"
        ):
            SqliteSessionStore(connection, clock=lambda: self.now)

        self.assertFalse(connection.in_transaction)
        self.assertEqual(
            connection.execute(
                "SELECT type, tbl_name FROM sqlite_master "
                "WHERE name='durable_sessions_expiry'"
            ).fetchone(),
            None,
        )
        self.assertEqual(
            connection.execute(
                "SELECT type FROM sqlite_master "
                "WHERE name='durable_sessions'"
            ).fetchone(),
            ("table",),
        )

    def test_constructor_rejects_existing_expiry_index_on_wrong_column(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(
            """CREATE TABLE durable_sessions (
                token_hash BLOB PRIMARY KEY
                    CHECK(typeof(token_hash) = 'blob' AND length(token_hash) = 32),
                account_id INTEGER NOT NULL CHECK(account_id > 0),
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL CHECK(expires_at > created_at)
            )"""
        )
        connection.execute(
            "CREATE INDEX durable_sessions_expiry ON durable_sessions(account_id)"
        )

        with self.assertRaisesRegex(ValueError, "incompatible durable session expiry index"):
            SqliteSessionStore(connection, clock=lambda: self.now)

        self.assertFalse(connection.in_transaction)
        self.assertEqual(
            tuple(row[2] for row in connection.execute(
                "PRAGMA index_info(durable_sessions_expiry)"
            ).fetchall()),
            ("account_id",),
        )



    def test_rotate_replaces_old_token_and_preserves_account(self):
        original = self.store.issue(501)
        replacement = self.store.rotate(original, ttl_seconds=30)

        self.assertEqual(len(replacement), 43)
        self.assertEqual(self.store.resolve(replacement), 501)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(original)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )

    def test_rotate_in_transaction_respects_caller_rollback_boundary(self):
        original = self.store.issue(502)
        self.db.execute("BEGIN IMMEDIATE")

        replacement = self.store.rotate_in_transaction(original)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(self.store.resolve_in_transaction(replacement), 502)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve_in_transaction(original)

        self.db.rollback()
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(original), 502)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(replacement)

    def test_rotate_in_transaction_failure_rolls_back_only_its_savepoint(self):
        expired = self.store.issue(503, ttl_seconds=1)
        self.now += 1
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("CREATE TABLE caller_state (value INTEGER NOT NULL)")
        self.db.execute("INSERT INTO caller_state VALUES (7)")

        with self.assertRaisesRegex(SessionError, "expired session"):
            self.store.rotate_in_transaction(expired)

        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_state").fetchone(),
            (7,),
        )
        self.db.commit()
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_state").fetchone(),
            (7,),
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )

    def test_rotate_in_transaction_rolls_back_insert_when_delete_fails(self):
        original = self.store.issue(503)
        self.db.execute(
            "CREATE TRIGGER reject_session_delete "
            "BEFORE DELETE ON durable_sessions "
            "BEGIN SELECT RAISE(ABORT, 'injected delete failure'); END"
        )
        self.db.execute("CREATE TABLE caller_state (value INTEGER NOT NULL)")
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("INSERT INTO caller_state VALUES (11)")

        with self.assertRaisesRegex(sqlite3.IntegrityError, "injected delete failure"):
            self.store.rotate_in_transaction(original)

        # The SAVEPOINT must undo the replacement INSERT while preserving the
        # caller's outer transaction and unrelated work.
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_state").fetchone(),
            (11,),
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )
        self.db.commit()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(original), 503)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )

    def test_rotate_rejects_expired_and_revoked_tokens_without_replacement(self):
        expired = self.store.issue(504, ttl_seconds=1)
        revoked = self.store.issue(505)
        self.assertTrue(self.store.revoke(revoked))
        self.now += 1

        with self.assertRaisesRegex(SessionError, "expired session"):
            self.store.rotate(expired)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.rotate(revoked)

        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)

    def test_rotate_rejects_invalid_ttl_without_consuming_old_token(self):
        original = self.store.issue(506)
        for ttl in (True, 0, -1, 1.5, "30", 31_536_001):
            with self.subTest(ttl=ttl), self.assertRaisesRegex(
                ValueError, "session ttl"
            ):
                self.store.rotate(original, ttl_seconds=ttl)
        self.assertEqual(self.store.resolve(original), 506)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )

    def test_concurrent_rotation_of_one_token_has_exactly_one_winner(self):
        original = self.store.issue(507)
        barrier = threading.Barrier(2)

        def rotate_once(_):
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                store = SqliteSessionStore(
                    connection, ttl_seconds=60, clock=lambda: self.now
                )
                barrier.wait(timeout=5)
                try:
                    return store.rotate(original)
                except SessionError:
                    return None
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            replacements = list(pool.map(rotate_once, range(2)))

        winners = [token for token in replacements if token is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(self.store.resolve(winners[0]), 507)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(original)


    def test_integrity_audit_rejects_table_trigger_without_executing_or_removing_it(self):
        self.store.issue(509)
        self.db.execute("CREATE TABLE trigger_side_effect (value INTEGER)")
        self.db.execute(
            "CREATE TRIGGER unexpected_session_trigger "
            "AFTER INSERT ON durable_sessions "
            "BEGIN INSERT INTO trigger_side_effect VALUES (NEW.account_id); END"
        )

        with self.assertRaisesRegex(SessionError, "invalid session store"):
            self.store.verify_integrity()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM trigger_side_effect").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='trigger' AND name='unexpected_session_trigger'"
            ).fetchone(),
            ("unexpected_session_trigger",),
        )


    def test_integrity_audit_rejects_temp_table_trigger_without_executing_or_removing_it(self):
        self.store.issue(510)
        self.db.execute("CREATE TABLE trigger_side_effect (value INTEGER)")
        self.db.execute(
            "CREATE TEMP TRIGGER unexpected_temp_session_trigger "
            "AFTER INSERT ON durable_sessions "
            "BEGIN INSERT INTO trigger_side_effect VALUES (NEW.account_id); END"
        )

        with self.assertRaisesRegex(SessionError, "invalid session store"):
            self.store.verify_integrity()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM trigger_side_effect").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT name FROM sqlite_temp_master "
                "WHERE type='trigger' AND name='unexpected_temp_session_trigger'"
            ).fetchone(),
            ("unexpected_temp_session_trigger",),
        )


    def test_integrity_audit_rejects_missing_expiry_index_without_repair(self):
        self.store.issue(508)
        self.db.execute("DROP INDEX durable_sessions_expiry")

        with self.assertRaisesRegex(SessionError, "invalid session store"):
            self.store.verify_integrity()

        self.assertIsNone(
            self.db.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='index' AND name='durable_sessions_expiry'"
            ).fetchone()
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_constructor_validates_existing_store_without_waiting_for_writer(self):
        writer = sqlite3.connect(self.path, timeout=0, isolation_level=None)
        reader = sqlite3.connect(self.path, timeout=0, isolation_level=None)
        self.addCleanup(writer.close)
        self.addCleanup(reader.close)

        token = self.store.issue(777)
        writer.execute("BEGIN IMMEDIATE")
        try:
            # Initialized-store validation must stay read-only. A second
            # connection holding SQLite's RESERVED lock must not block it.
            store = SqliteSessionStore(
                reader, ttl_seconds=60, clock=lambda: self.now
            )
            self.assertFalse(reader.in_transaction)
        finally:
            writer.rollback()

        # Resolution takes a write reservation; verify it after the competing
        # writer releases its lock rather than conflating it with construction.
        self.assertEqual(store.resolve(token), 777)


    def test_constructor_reuses_existing_schema_on_query_only_connection(self):
        token = self.store.issue(778)
        reader = sqlite3.connect(
            self.path, timeout=0, isolation_level=None
        )
        self.addCleanup(reader.close)
        reader.execute("PRAGMA query_only = ON")

        store = SqliteSessionStore(
            reader, ttl_seconds=60, clock=lambda: self.now
        )

        self.assertFalse(reader.in_transaction)
        self.assertEqual(reader.execute(
            "SELECT account_id FROM durable_sessions"
        ).fetchone(), (778,))
        self.assertEqual(store.ttl_seconds, 60)
        self.assertEqual(self.store.resolve(token), 778)

    def test_revoked_session_stays_invalid_after_store_reopen(self):
        token = self.store.issue(314)
        self.assertTrue(self.store.revoke(token))
        digest = hashlib.sha256(token.encode("ascii")).digest()
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            0,
        )

        self.db.close()
        reopened = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(reopened.close)
        self.db = reopened
        self.store = SqliteSessionStore(
            reopened, ttl_seconds=60, clock=lambda: self.now
        )

        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(token)
        self.assertEqual(
            reopened.execute(
                "SELECT count(*) FROM durable_sessions WHERE token_hash=?",
                (digest,),
            ).fetchone()[0],
            0,
        )
        self.assertFalse(reopened.in_transaction)


    def test_rotated_session_survives_store_reopen_and_old_token_stays_revoked(self):
        original = self.store.issue(913)
        replacement = self.store.rotate(original)

        self.db.close()
        reopened = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(reopened.close)
        self.db = reopened
        self.store = SqliteSessionStore(
            reopened, ttl_seconds=60, clock=lambda: self.now
        )

        self.assertEqual(self.store.resolve(replacement), 913)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(original)
        self.assertFalse(reopened.in_transaction)


    def test_purge_expired_rolls_back_batch_when_delete_trigger_aborts(self):
        expired = self.store.issue(620, ttl_seconds=1)
        active = self.store.issue(621, ttl_seconds=30)
        self.now += 1
        self.db.execute(
            "CREATE TRIGGER reject_expired_session_delete "
            "BEFORE DELETE ON durable_sessions "
            "WHEN OLD.account_id = 620 "
            "BEGIN SELECT RAISE(ABORT, 'injected purge failure'); END"
        )

        with self.assertRaisesRegex(sqlite3.IntegrityError, "injected purge failure"):
            self.store.purge_expired(batch_size=1)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(active), 621)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE token_hash=?",
                (hashlib.sha256(expired.encode("ascii")).digest(),),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=620"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=621"
            ).fetchone()[0],
            1,
        )



    def test_rotate_preserves_caller_savepoint_with_same_name(self):
        original = self.store.issue(914)
        self.db.execute("BEGIN IMMEDIATE")
        # Keep the table definition outside the caller savepoint so the
        # rollback tests row isolation rather than rolling back the schema.
        self.db.execute(
            "CREATE TABLE caller_session_work (value INTEGER NOT NULL)"
        )
        self.db.execute("SAVEPOINT durable_session_rotation")
        self.db.execute("INSERT INTO caller_session_work VALUES (23)")

        replacement = self.store.rotate_in_transaction(original)

        self.assertEqual(self.store.resolve_in_transaction(replacement), 914)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve_in_transaction(original)

        # The inner rotation savepoint must be released without releasing
        # the caller's same-named savepoint. Rolling back the caller boundary
        # restores the original token and removes the uncommitted replacement.
        self.db.execute("ROLLBACK TO SAVEPOINT durable_session_rotation")
        self.db.execute("RELEASE SAVEPOINT durable_session_rotation")
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_session_work").fetchall(),
            [],
        )
        self.assertEqual(self.store.resolve_in_transaction(original), 914)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve_in_transaction(replacement)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(original), 914)


    def test_rotate_failure_preserves_caller_savepoint_with_same_name(self):
        expired = self.store.issue(915, ttl_seconds=1)
        self.now += 1

        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute(
            "CREATE TABLE caller_session_work (value INTEGER NOT NULL)"
        )
        self.db.execute("SAVEPOINT durable_session_rotation")
        self.db.execute("INSERT INTO caller_session_work VALUES (31)")

        with self.assertRaisesRegex(SessionError, "expired session"):
            self.store.rotate_in_transaction(expired)

        # The failed inner rotation must roll back only its own savepoint.
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_session_work").fetchall(),
            [(31,)],
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )

        # The caller's same-named savepoint must still be usable.
        self.db.execute("ROLLBACK TO SAVEPOINT durable_session_rotation")
        self.db.execute("RELEASE SAVEPOINT durable_session_rotation")
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_session_work").fetchall(),
            [],
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)



    def test_revoke_all_for_account_serializes_with_authorized_transaction(self):
        first = self.store.issue(93)
        second = self.store.issue(93)
        other = self.store.issue(94)

        second_connection = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(second_connection.close)
        second_store = SqliteSessionStore(
            second_connection, ttl_seconds=60, clock=lambda: self.now
        )
        # Fail immediately if revoke-all attempts to cross the active writer.
        second_connection.execute("PRAGMA busy_timeout = 0")
        self.db.execute(
            "CREATE TABLE protected_state (account_id INTEGER NOT NULL, value TEXT NOT NULL)"
        )

        with self.store.authorized_transaction(first) as account_id:
            self.assertEqual(account_id, 93)
            with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                second_store.revoke_all_for_account(93)
            self.assertTrue(self.db.in_transaction)
            self.db.execute(
                "INSERT INTO protected_state(account_id, value) VALUES (?, ?)",
                (account_id, "committed-before-revoke-all"),
            )

        # The protected transaction commits first; revoke-all then removes
        # every session for the account without touching another account.
        self.assertEqual(second_store.revoke_all_for_account(93), 2)
        self.assertEqual(second_store.revoke_all_for_account(93), 0)
        self.assertEqual(self.store.resolve(other), 94)
        for token in (first, second):
            with self.subTest(token_hash=hashlib.sha256(token.encode()).hexdigest()[:8]):
                with self.assertRaises(SessionError):
                    self.store.resolve(token)
        self.assertEqual(
            self.db.execute(
                "SELECT value FROM protected_state WHERE account_id=93"
            ).fetchone()[0],
            "committed-before-revoke-all",
        )
        self.assertFalse(self.db.in_transaction)


    def test_integrity_audit_rolls_back_when_clock_fails(self):
        token = self.store.issue(744)

        def failing_clock():
            raise RuntimeError("injected clock failure")

        self.store.clock = failing_clock
        with self.assertRaisesRegex(ValueError, "session clock failed"):
            self.store.verify_integrity()

        # The audit owns its read transaction and must release it even when
        # the captured clock cannot be obtained.
        self.assertFalse(self.db.in_transaction)

        self.store.clock = lambda: self.now
        self.assertEqual(self.store.resolve(token), 744)
        self.assertFalse(self.db.in_transaction)


    def test_integrity_audit_runs_on_read_only_connection(self):
        token = self.store.issue(742)
        self.now += 60
        self.store.issue(743, ttl_seconds=120)

        read_only = sqlite3.connect(
            f"file:{self.path}?mode=ro", uri=True,
            timeout=10, isolation_level=None,
        )
        self.addCleanup(read_only.close)
        audit_store = SqliteSessionStore(
            read_only, ttl_seconds=60, clock=lambda: self.now
        )

        self.assertEqual(
            audit_store.verify_integrity(),
            {
                "session_count": 2,
                "active_session_count": 1,
                "expired_session_count": 1,
            },
        )
        self.assertFalse(read_only.in_transaction)
        self.assertEqual(
            read_only.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            2,
        )
        # The audit is read-only; explicit expiry resolution on the writable
        # owner connection remains responsible for deleting an expired row.
        with self.assertRaisesRegex(SessionError, "expired"):
            self.store.resolve(token)
        self.assertEqual(
            read_only.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            1,
        )


    def test_revoke_all_for_account_in_transaction_preserves_caller_transaction(self):
        first = self.store.issue(701)
        second = self.store.issue(701)
        other = self.store.issue(702)
        self.db.execute("CREATE TABLE account_security_events (account_id INTEGER)")
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("INSERT INTO account_security_events VALUES (701)")

        self.assertEqual(
            self.store.revoke_all_for_account_in_transaction(701), 2
        )
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=701"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(self.store.resolve_in_transaction(other), 702)

        # The caller decides the atomic outcome. Rolling back restores both
        # sessions and the caller's unrelated security event.
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(first), 701)
        self.assertEqual(self.store.resolve(second), 701)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM account_security_events"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(self.store.resolve(other), 702)

    def test_revoke_all_for_account_in_transaction_requires_transaction(self):
        token = self.store.issue(703)
        with self.assertRaisesRegex(ValueError, "active SQLite transaction"):
            self.store.revoke_all_for_account_in_transaction(703)
        self.assertEqual(self.store.resolve(token), 703)

    def test_revoke_all_for_account_in_transaction_rejects_invalid_id_without_mutation(self):
        token = self.store.issue(704)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            for account_id in (True, 0, -1, "704", 1.0):
                with self.subTest(account_id=account_id):
                    with self.assertRaisesRegex(ValueError, "invalid account id"):
                        self.store.revoke_all_for_account_in_transaction(account_id)
            self.assertEqual(self.store.resolve_in_transaction(token), 704)
        finally:
            self.db.rollback()

    def test_purge_waits_for_writer_before_sampling_expiry_clock(self):
        expired = self.store.issue(705, ttl_seconds=1)
        self.now += 1

        clock_called = threading.Event()
        worker_started = threading.Event()
        worker_done = threading.Event()
        outcomes = {}
        blocker = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(blocker.close)
        blocker.execute("BEGIN IMMEDIATE")

        def tracked_clock():
            clock_called.set()
            return self.now

        def purge():
            # sqlite3 connections are thread-affine by default: create and
            # close this worker's connection in the worker thread itself.
            other_db = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                other_store = SqliteSessionStore(
                    other_db, ttl_seconds=60, clock=tracked_clock
                )
                worker_started.set()
                outcomes["removed"] = other_store.purge_expired(batch_size=1)
                outcomes["in_transaction"] = other_db.in_transaction
            except BaseException as exc:
                outcomes["error"] = exc
            finally:
                other_db.close()
                worker_done.set()

        thread = threading.Thread(target=purge)
        thread.start()
        self.assertTrue(worker_started.wait(timeout=5))
        try:
            # BEGIN IMMEDIATE must acquire the writer reservation before the
            # cleanup clock is sampled. The blocked connection must not call it.
            self.assertFalse(clock_called.wait(timeout=0.2))
            self.now += 1
        finally:
            blocker.rollback()
            thread.join(timeout=10)

        self.assertFalse(thread.is_alive())
        self.assertTrue(worker_done.is_set())
        self.assertTrue(clock_called.is_set())
        self.assertNotIn("error", outcomes)
        self.assertEqual(outcomes["removed"], 1)
        self.assertFalse(outcomes["in_transaction"])
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(expired)


    def test_rotation_persists_only_replacement_digest(self):
        original = self.store.issue(508)
        original_digest = hashlib.sha256(original.encode("ascii")).digest()

        replacement = self.store.rotate(original)
        replacement_digest = hashlib.sha256(replacement.encode("ascii")).digest()

        rows = self.db.execute(
            "SELECT token_hash, account_id FROM durable_sessions"
        ).fetchall()
        self.assertEqual(rows, [(replacement_digest, 508)])
        self.assertNotEqual(original_digest, replacement_digest)
        self.assertNotIn(original_digest, [row[0] for row in rows])
        self.assertNotIn(original.encode("ascii"), [row[0] for row in rows])
        self.assertNotIn(replacement.encode("ascii"), [row[0] for row in rows])
        self.assertEqual(self.store.resolve(replacement), 508)
        with self.assertRaisesRegex(SessionError, "invalid session"):
            self.store.resolve(original)
        self.assertFalse(self.db.in_transaction)


    def test_revoke_all_in_transaction_is_statement_atomic_on_delete_failure(self):
        first = self.store.issue(8801)
        second = self.store.issue(8801)
        other = self.store.issue(8802)

        self.db.execute(
            "CREATE TRIGGER reject_account_session_delete "
            "BEFORE DELETE ON durable_sessions "
            "WHEN OLD.account_id = 8801 "
            "BEGIN SELECT RAISE(ABORT, 'injected account revoke failure'); END"
        )
        self.db.execute("BEGIN IMMEDIATE")
        with self.assertRaisesRegex(
            sqlite3.IntegrityError, "injected account revoke failure"
        ):
            self.store.revoke_all_for_account_in_transaction(8801)

        # A failed DELETE must not partially revoke the account's sessions or
        # take ownership of the caller's transaction.
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=8801"
            ).fetchone()[0],
            2,
        )
        self.assertEqual(self.store.resolve_in_transaction(other), 8802)

        self.db.execute("DROP TRIGGER reject_account_session_delete")
        self.assertEqual(
            self.store.revoke_all_for_account_in_transaction(8801), 2
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=8801"
            ).fetchone()[0],
            0,
        )

        # The caller still owns the final outcome and can roll back the
        # successful revocation together with its surrounding work.
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(first), 8801)
        self.assertEqual(self.store.resolve(second), 8801)
        self.assertEqual(self.store.resolve(other), 8802)


    def test_bounded_purge_rolls_back_earlier_delete_when_later_row_fails(self):
        first = self.store.issue(101, ttl_seconds=1)
        second = self.store.issue(102, ttl_seconds=1)
        active = self.store.issue(103, ttl_seconds=30)
        ordered_digests = sorted(
            hashlib.sha256(token.encode("ascii")).digest()
            for token in (first, second)
        )
        failing_digest = ordered_digests[1]
        self.now += 1

        self.db.execute(
            "CREATE TRIGGER reject_second_expired_delete "
            "BEFORE DELETE ON durable_sessions "
            f"WHEN OLD.token_hash = X'{failing_digest.hex()}' "
            "BEGIN SELECT RAISE(ABORT, 'injected second-row failure'); END"
        )

        with self.assertRaisesRegex(
            sqlite3.IntegrityError, "injected second-row failure"
        ):
            self.store.purge_expired(batch_size=2)

        # The first DELETE in the batch must be rolled back too.
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM durable_sessions").fetchone()[0],
            3,
        )
        self.assertEqual(self.store.resolve(active), 103)
        for token in (first, second):
            with self.subTest(token_digest=hashlib.sha256(token.encode()).hexdigest()[:8]):
                with self.assertRaises(SessionError):
                    self.store.resolve(token)

if __name__ == "__main__":
    unittest.main()
