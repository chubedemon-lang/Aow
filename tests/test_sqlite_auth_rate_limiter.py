"""Tests for persistent synthetic authentication throttling."""
import os
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from server.sqlite_auth_rate_limiter import (
    AuthenticationRateLimited,
    SqliteAuthRateLimiter,
)


class HostilePrincipal(str):
    """A string subclass whose validation hooks must never execute."""

    def __len__(self):
        raise AssertionError("custom __len__ hook must not run")

    def encode(self, *args, **kwargs):
        raise AssertionError("custom encode hook must not run")

    def strip(self, *args, **kwargs):
        raise AssertionError("custom strip hook must not run")


class HostileIntClock(int):
    def __float__(self):
        raise AssertionError("custom integer clock conversion must not run")


class HostileFloatClock(float):
    def __float__(self):
        raise AssertionError("custom float clock conversion must not run")


class SqliteAuthRateLimiterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "auth.sqlite3")
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(self.db.close)
        self.now = [1_000.0]
        self.secret = b"r" * 32
        self.limiter = SqliteAuthRateLimiter(
            self.db, self.secret, max_attempts=3, window_seconds=60,
            lockout_seconds=30, clock=lambda: self.now[0],
        )

    def test_clock_rejects_numeric_subclasses_before_float_hooks(self):
        for value in (HostileIntClock(1_000), HostileFloatClock(1_000.0)):
            with self.subTest(clock_type=type(value).__name__):
                limiter = SqliteAuthRateLimiter(
                    self.db, self.secret, clock=lambda value=value: value
                )
                with self.assertRaisesRegex(ValueError, "finite non-negative"):
                    limiter.check_allowed("alice")
                with self.assertRaisesRegex(ValueError, "finite non-negative"):
                    limiter.record_failure("alice")
                self.assertFalse(self.db.in_transaction)
                self.assertEqual(
                    self.db.execute(
                        "SELECT count(*) FROM auth_attempt_limits"
                    ).fetchone()[0],
                    0,
                )

    def test_check_allowed_samples_clock_after_write_reservation(self):
        events = []

        def clock():
            events.append("clock")
            return self.now[0]

        limiter = SqliteAuthRateLimiter(
            self.db, self.secret, max_attempts=3, window_seconds=60,
            lockout_seconds=30, clock=clock,
        )
        self.db.set_trace_callback(
            lambda statement: events.append(statement.strip().upper())
        )
        try:
            events.clear()
            limiter.check_allowed("alice")
        finally:
            self.db.set_trace_callback(None)

        self.assertGreaterEqual(len(events), 3)
        self.assertEqual(events[0], "BEGIN IMMEDIATE")
        self.assertEqual(
            events[1],
            "UPDATE AUTH_ATTEMPT_LIMITS SET ATTEMPT_COUNT = ATTEMPT_COUNT WHERE 0",
        )
        self.assertEqual(events[2], "clock")

    def test_record_failure_in_deferred_transaction_waits_before_sampling_clock(self):
        blocker = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(blocker.close)
        ready = threading.Event()
        proceed = threading.Event()
        update_started = threading.Event()
        clock_called = threading.Event()
        results = []
        errors = []

        def worker():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                def clock():
                    clock_called.set()
                    return self.now[0]

                limiter = SqliteAuthRateLimiter(
                    connection, self.secret, max_attempts=3,
                    window_seconds=60, lockout_seconds=30, clock=clock,
                )
                connection.set_trace_callback(
                    lambda statement: update_started.set()
                    if statement.strip().upper().startswith(
                        "UPDATE AUTH_ATTEMPT_LIMITS SET ATTEMPT_COUNT = ATTEMPT_COUNT WHERE 0"
                    ) else None
                )
                ready.set()
                if not proceed.wait(timeout=5):
                    raise TimeoutError("test writer was not released")
                connection.execute("BEGIN")
                results.append(limiter.record_failure_in_transaction("alice"))
                connection.commit()
            except BaseException as exc:
                errors.append(exc)
                if connection.in_transaction:
                    connection.rollback()
            finally:
                connection.close()

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(ready.wait(timeout=5))
        blocker.execute("BEGIN IMMEDIATE")
        proceed.set()
        try:
            self.assertTrue(update_started.wait(timeout=5))
            # The worker is blocked while upgrading its deferred transaction.
            # Its injected clock must not run until the writer lock is released.
            self.assertFalse(clock_called.wait(timeout=0.1))
        finally:
            blocker.commit()
            thread.join(timeout=10)

        self.assertFalse(thread.is_alive(), "deferred writer did not finish")
        self.assertEqual(errors, [])
        self.assertEqual(results, [1])
        self.assertTrue(clock_called.is_set())

    def test_check_allowed_in_deferred_transaction_waits_for_writer_before_clock(self):
        blocker = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(blocker.close)
        ready = threading.Event()
        proceed = threading.Event()
        update_started = threading.Event()
        clock_called = threading.Event()
        errors = []

        def worker():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                def clock():
                    clock_called.set()
                    return self.now[0]

                limiter = SqliteAuthRateLimiter(
                    connection, self.secret, max_attempts=3,
                    window_seconds=60, lockout_seconds=30, clock=clock,
                )
                connection.set_trace_callback(
                    lambda statement: update_started.set()
                    if statement.strip().upper().startswith(
                        "UPDATE AUTH_ATTEMPT_LIMITS SET ATTEMPT_COUNT = ATTEMPT_COUNT WHERE 0"
                    ) else None
                )
                ready.set()
                if not proceed.wait(timeout=5):
                    raise TimeoutError("test writer was not released")
                connection.execute("BEGIN")
                limiter.check_allowed_in_transaction("alice")
                connection.commit()
            except BaseException as exc:
                errors.append(exc)
                if connection.in_transaction:
                    connection.rollback()
            finally:
                connection.close()

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(ready.wait(timeout=5))
        blocker.execute("BEGIN IMMEDIATE")
        proceed.set()
        try:
            self.assertTrue(update_started.wait(timeout=5))
            # The deferred transaction must wait for the writer reservation;
            # the clock and state read cannot run against a stale snapshot.
            self.assertFalse(clock_called.wait(timeout=0.1))
        finally:
            blocker.commit()
            thread.join(timeout=10)

        self.assertFalse(thread.is_alive(), "deferred reader did not finish")
        self.assertEqual(errors, [])
        self.assertTrue(clock_called.is_set())

    def test_clock_exceptions_are_redacted_and_transactions_are_preserved(self):
        def broken_clock():
            raise RuntimeError("private operator clock implementation detail")

        limiter = SqliteAuthRateLimiter(
            self.db, self.secret, clock=broken_clock
        )
        for operation in (limiter.check_allowed, limiter.record_failure):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(
                    ValueError, "authentication rate-limit clock failed"
                ) as caught:
                    operation("alice")
                self.assertNotIn("private operator clock", str(caught.exception))
                self.assertFalse(self.db.in_transaction)

        self.db.execute("BEGIN IMMEDIATE")
        with self.assertRaisesRegex(
            ValueError, "authentication rate-limit clock failed"
        ):
            limiter.record_failure_in_transaction("alice")
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )
        self.db.rollback()

    def test_lockout_starts_at_threshold_and_expires_at_exact_boundary(self):
        self.assertEqual(self.limiter.record_failure("alice"), 1)
        self.assertEqual(self.limiter.record_failure("alice"), 2)
        self.limiter.check_allowed("alice")
        self.assertEqual(self.limiter.record_failure("alice"), 3)
        with self.assertRaises(AuthenticationRateLimited):
            self.limiter.check_allowed("alice")
        self.now[0] = 1_029.999
        with self.assertRaises(AuthenticationRateLimited):
            self.limiter.check_allowed("alice")
        self.now[0] = 1_030.0
        self.limiter.check_allowed("alice")
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )

    def test_failure_window_expires_before_threshold(self):
        self.assertEqual(self.limiter.record_failure("alice"), 1)
        self.assertEqual(self.limiter.record_failure("alice"), 2)
        self.now[0] += 60
        self.limiter.check_allowed("alice")
        self.assertEqual(self.limiter.record_failure("alice"), 1)

    def test_success_clears_failure_bucket(self):
        self.limiter.record_failure("alice")
        self.limiter.record_failure("alice")
        self.limiter.record_success("alice")
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )
        self.limiter.check_allowed("alice")

    def test_only_keyed_digest_is_persisted(self):
        principal = "private-user-name-not-for-storage"
        self.limiter.record_failure(principal)
        raw = Path(self.path).read_bytes()
        self.assertNotIn(principal.encode("utf-8"), raw)
        digest = self.db.execute(
            "SELECT principal_digest FROM auth_attempt_limits"
        ).fetchone()[0]
        self.assertEqual(len(digest), 32)
        self.assertNotEqual(digest, principal.encode("utf-8"))

    def test_invalid_principals_share_one_bounded_bucket(self):
        self.limiter.record_failure(None)
        self.limiter.record_failure(object())
        self.limiter.record_failure("\x00also-invalid")
        with self.assertRaises(AuthenticationRateLimited):
            self.limiter.check_allowed("\x00bad")

    def test_transaction_helpers_leave_commit_and_rollback_to_caller(self):
        self.db.execute("BEGIN IMMEDIATE")
        self.limiter.record_failure_in_transaction("alice")
        self.db.rollback()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )

        self.db.execute("BEGIN IMMEDIATE")
        self.limiter.record_failure_in_transaction("alice")
        self.db.commit()

        self.db.execute("BEGIN IMMEDIATE")
        self.limiter.record_success_in_transaction("alice")
        self.db.rollback()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            1,
        )

        self.db.execute("BEGIN IMMEDIATE")
        self.limiter.record_success_in_transaction("alice")
        self.db.commit()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )

    def test_transaction_helpers_require_caller_transaction(self):
        with self.assertRaisesRegex(ValueError, "transaction"):
            self.limiter.record_failure_in_transaction("alice")
        with self.assertRaisesRegex(ValueError, "transaction"):
            self.limiter.record_success_in_transaction("alice")

    def test_rejects_invalid_configuration(self):
        for secret in (b"short", "s" * 32, bytearray(b"s" * 32), None):
            with self.subTest(secret=type(secret).__name__), self.assertRaises(ValueError):
                SqliteAuthRateLimiter(self.db, secret)
        for kwargs in (
            {"max_attempts": True},
            {"max_attempts": 0},
            {"window_seconds": 0},
            {"window_seconds": 86_401},
            {"lockout_seconds": -1},
            {"lockout_seconds": True},
            {"max_buckets": 0},
            {"max_buckets": True},
            {"max_buckets": 1_000_001},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                SqliteAuthRateLimiter(self.db, self.secret, **kwargs)

    def test_concurrent_failures_are_serialized_across_connections(self):
        worker_count = 8
        barrier = threading.Barrier(worker_count)
        errors = []

        def worker():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                limiter = SqliteAuthRateLimiter(
                    connection, self.secret, max_attempts=3,
                    window_seconds=60, lockout_seconds=30,
                    clock=lambda: self.now[0],
                )
                limiter.check_allowed("alice")
                barrier.wait(timeout=10)
                limiter.record_failure("alice")
            except BaseException as exc:
                errors.append(exc)
            finally:
                connection.close()

        threads = [threading.Thread(target=worker) for _ in range(worker_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)

        self.assertFalse(errors, repr(errors))
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        row = self.db.execute(
            """SELECT attempt_count, blocked_until
               FROM auth_attempt_limits"""
        ).fetchone()
        self.assertEqual(row[0], 3)
        self.assertEqual(row[1], 1_030.0)


    def test_bucket_capacity_is_bounded_and_expired_rows_are_pruned(self):
        limiter = SqliteAuthRateLimiter(
            self.db, self.secret, max_attempts=3, window_seconds=60,
            lockout_seconds=30, max_buckets=2, clock=lambda: self.now[0],
        )
        limiter.record_failure("alice")
        limiter.record_failure("bob")
        with self.assertRaises(AuthenticationRateLimited):
            limiter.record_failure("carol")
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            2,
        )

        # Existing buckets remain usable at capacity; only a new principal is rejected.
        self.assertEqual(limiter.record_failure("alice"), 2)

        # Expired windows are pruned before a new bucket is inserted.
        self.now[0] += 60
        self.assertEqual(limiter.record_failure("carol"), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM auth_attempt_limits"
            ).fetchone()[0],
            1,
        )


    def test_string_subclasses_use_invalid_bucket_without_hooks(self):
        self.assertEqual(self.limiter.record_failure(HostilePrincipal("alice")), 1)
        self.assertEqual(self.limiter.record_failure(None), 2)
        self.assertEqual(self.limiter.record_failure(HostilePrincipal("bob")), 3)

        with self.assertRaises(AuthenticationRateLimited):
            self.limiter.check_allowed(HostilePrincipal("another-invalid-principal"))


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
                SqliteAuthRateLimiter(connection, self.secret)
        finally:
            sqlite3.Connection.close(connection)


    def test_existing_valid_schema_is_checked_without_a_database_write(self):
        before_changes = self.db.total_changes
        before_schema = self.db.execute(
            "SELECT sql FROM sqlite_master WHERE name='auth_attempt_limits'"
        ).fetchone()[0]

        SqliteAuthRateLimiter(self.db, self.secret)

        after_schema = self.db.execute(
            "SELECT sql FROM sqlite_master WHERE name='auth_attempt_limits'"
        ).fetchone()[0]
        self.assertEqual(after_schema, before_schema)
        self.assertEqual(self.db.total_changes, before_changes)
        self.assertFalse(self.db.in_transaction)

    def test_constructor_rejects_existing_schema_missing_required_constraints(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(
            """CREATE TABLE auth_attempt_limits (
                principal_digest BLOB PRIMARY KEY,
                window_started_at REAL NOT NULL,
                attempt_count INTEGER NOT NULL,
                blocked_until REAL
            )"""
        )
        before_schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE name='auth_attempt_limits'"
        ).fetchone()[0]

        with self.assertRaisesRegex(
            ValueError, "incompatible authentication rate-limit"
        ):
            SqliteAuthRateLimiter(connection, self.secret)

        after_schema = connection.execute(
            "SELECT sql FROM sqlite_master WHERE name='auth_attempt_limits'"
        ).fetchone()[0]
        self.assertEqual(after_schema, before_schema)
        self.assertEqual(
            connection.execute(
                "SELECT count(*) FROM auth_attempt_limits"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(connection.in_transaction)

    def test_constructor_rejects_views_and_triggers_using_the_table_name(self):
        view_connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(view_connection.close)
        view_connection.execute(
            "CREATE VIEW auth_attempt_limits AS SELECT 1 AS placeholder"
        )
        with self.assertRaisesRegex(ValueError, "incompatible authentication rate-limit"):
            SqliteAuthRateLimiter(view_connection, self.secret)
        self.assertFalse(view_connection.in_transaction)

        trigger_connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(trigger_connection.close)
        SqliteAuthRateLimiter(trigger_connection, self.secret)
        trigger_connection.execute(
            "CREATE TABLE auth_attempt_audit (event TEXT NOT NULL)"
        )
        trigger_connection.execute(
            """CREATE TRIGGER auth_attempt_limits_side_effect
               AFTER INSERT ON auth_attempt_limits
               BEGIN
                   INSERT INTO auth_attempt_audit(event) VALUES ('insert');
               END"""
        )
        with self.assertRaisesRegex(ValueError, "incompatible authentication rate-limit triggers"):
            SqliteAuthRateLimiter(trigger_connection, self.secret)
        self.assertEqual(
            trigger_connection.execute(
                "SELECT count(*) FROM auth_attempt_audit"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(trigger_connection.in_transaction)


    def test_future_dated_failure_window_fails_closed_without_mutation(self):
        digest = self.limiter._principal_digest("future-window")
        stored = (1_001.0, 1, None)
        self.db.execute(
            """INSERT INTO auth_attempt_limits
               (principal_digest, window_started_at, attempt_count, blocked_until)
               VALUES (?, ?, ?, ?)""",
            (digest, *stored),
        )

        for operation in (self.limiter.check_allowed, self.limiter.record_failure):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(RuntimeError, "state is corrupt"):
                    operation("future-window")
                self.assertFalse(self.db.in_transaction)
                row = self.db.execute(
                    """SELECT window_started_at, attempt_count, blocked_until
                       FROM auth_attempt_limits WHERE principal_digest=?""",
                    (digest,),
                ).fetchone()
                self.assertEqual(row, stored)

    def test_lockout_deadline_before_window_start_fails_closed(self):
        digest = self.limiter._principal_digest("inverted-lockout")
        stored = (999.0, 3, 998.0)
        self.db.execute(
            """INSERT INTO auth_attempt_limits
               (principal_digest, window_started_at, attempt_count, blocked_until)
               VALUES (?, ?, ?, ?)""",
            (digest, *stored),
        )

        with self.assertRaisesRegex(RuntimeError, "state is corrupt"):
            self.limiter.check_allowed("inverted-lockout")
        self.assertFalse(self.db.in_transaction)
        row = self.db.execute(
            """SELECT window_started_at, attempt_count, blocked_until
               FROM auth_attempt_limits WHERE principal_digest=?""",
            (digest,),
        ).fetchone()
        self.assertEqual(row, stored)


    def test_purge_expired_removes_only_completed_windows_and_lockouts(self):
        limiter = SqliteAuthRateLimiter(
            self.db, self.secret, max_attempts=2, window_seconds=60,
            lockout_seconds=60, clock=lambda: self.now[0],
        )
        limiter.record_failure("expired-window")
        # Keep the second failure window one second newer so it is still
        # active at the purge boundary below.
        self.now[0] = 1_002.0
        limiter.record_failure("active-window")
        self.now[0] = 1_031.0
        limiter.record_failure("active-lockout")
        limiter.record_failure("active-lockout")
        # Create the expired lockout last so the next record_failure does not
        # eagerly prune it before the explicit maintenance operation is tested.
        self.now[0] = 1_000.0
        limiter.record_failure("expired-lockout")
        limiter.record_failure("expired-lockout")

        digests = {
            name: limiter._principal_digest(name)
            for name in (
                "expired-window", "active-window",
                "expired-lockout", "active-lockout",
            )
        }
        self.now[0] = 1_061.0
        self.assertEqual(limiter.purge_expired(), 2)
        remaining = {
            row[0] for row in self.db.execute(
                "SELECT principal_digest FROM auth_attempt_limits"
            ).fetchall()
        }
        self.assertEqual(
            remaining, {digests["active-lockout"], digests["active-window"]}
        )
        self.assertFalse(self.db.in_transaction)

    def test_purge_expired_batch_is_bounded_and_idempotent(self):
        limiter = SqliteAuthRateLimiter(
            self.db, self.secret, max_attempts=3, window_seconds=60,
            lockout_seconds=30, clock=lambda: self.now[0],
        )
        for principal in ("a", "b", "c", "d", "e"):
            limiter.record_failure(principal)
        self.now[0] += 60

        self.assertEqual(limiter.purge_expired(batch_size=2), 2)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            3,
        )
        self.assertEqual(limiter.purge_expired(batch_size=2), 2)
        self.assertEqual(limiter.purge_expired(batch_size=2), 1)
        self.assertEqual(limiter.purge_expired(batch_size=2), 0)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )

    def test_purge_expired_validates_batch_size_without_mutation(self):
        self.limiter.record_failure("alice")
        self.now[0] += 60
        for batch_size in (True, 0, -1, 1.5, "1", 10_001):
            with self.subTest(batch_size=batch_size):
                with self.assertRaisesRegex(
                    ValueError, "purge batch size"
                ):
                    self.limiter.purge_expired(batch_size=batch_size)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)

    def test_purge_expired_in_transaction_preserves_caller_rollback_boundary(self):
        self.limiter.record_failure("alice")
        self.now[0] += 60
        self.db.execute("BEGIN IMMEDIATE")
        self.assertEqual(self.limiter.purge_expired_in_transaction(), 1)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)

    def test_purge_expired_in_transaction_requires_caller_transaction(self):
        with self.assertRaisesRegex(ValueError, "transaction"):
            self.limiter.purge_expired_in_transaction()
        self.assertFalse(self.db.in_transaction)


    def test_purge_expired_in_deferred_transaction_waits_for_writer_before_clock(self):
        self.limiter.record_failure("alice")
        blocker = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(blocker.close)
        ready = threading.Event()
        proceed = threading.Event()
        update_started = threading.Event()
        clock_called = threading.Event()
        errors = []
        removed = []

        def worker():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                def clock():
                    clock_called.set()
                    return self.now[0]

                limiter = SqliteAuthRateLimiter(
                    connection, self.secret, clock=clock
                )
                connection.set_trace_callback(
                    lambda statement: update_started.set()
                    if statement.strip().upper().startswith(
                        "UPDATE AUTH_ATTEMPT_LIMITS SET ATTEMPT_COUNT = ATTEMPT_COUNT WHERE 0"
                    ) else None
                )
                ready.set()
                if not proceed.wait(timeout=5):
                    raise TimeoutError("test writer was not released")
                connection.execute("BEGIN")
                removed.append(limiter.purge_expired_in_transaction())
                connection.commit()
            except BaseException as exc:
                errors.append(exc)
                if connection.in_transaction:
                    connection.rollback()
            finally:
                connection.close()

        thread = threading.Thread(target=worker)
        thread.start()
        self.assertTrue(ready.wait(timeout=5))
        blocker.execute("BEGIN IMMEDIATE")
        proceed.set()
        try:
            self.assertTrue(update_started.wait(timeout=5))
            # The deferred transaction must obtain the writer reservation
            # before sampling the clock; otherwise it would use stale time.
            self.assertFalse(clock_called.wait(timeout=0.1))
            self.now[0] += 60
        finally:
            blocker.commit()
            thread.join(timeout=10)

        self.assertFalse(thread.is_alive(), "deferred cleanup did not finish")
        self.assertEqual(errors, [])
        self.assertEqual(removed, [1])
        self.assertTrue(clock_called.is_set())
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            0,
        )



    def test_non_finite_or_negative_clock_fails_closed_without_mutation(self):
        for value in (float("nan"), float("inf"), float("-inf"), -1.0):
            with self.subTest(clock_value=value):
                limiter = SqliteAuthRateLimiter(
                    self.db, self.secret, clock=lambda value=value: value
                )
                for operation in (limiter.check_allowed, limiter.record_failure):
                    with self.assertRaisesRegex(ValueError, "finite non-negative"):
                        operation("invalid-clock")
                    self.assertFalse(self.db.in_transaction)
                    self.assertEqual(
                        self.db.execute(
                            "SELECT count(*) FROM auth_attempt_limits"
                        ).fetchone()[0],
                        0,
                    )

    def test_bounded_purge_uses_stable_digest_order_for_equal_expiry(self):
        # Equal timestamps exercise the documented digest tie-breaker rather
        # than depending on SQLite's incidental row order.
        digests = {
            principal: self.limiter._principal_digest(principal)
            for principal in ("purge-a", "purge-b", "purge-c", "purge-d")
        }
        for digest in digests.values():
            self.db.execute(
                """INSERT INTO auth_attempt_limits
                   (principal_digest, window_started_at, attempt_count, blocked_until)
                   VALUES (?, ?, ?, NULL)""",
                (digest, self.now[0] - 60, 1),
            )
        expected_remaining = set(sorted(digests.values())[2:])

        removed = self.limiter.purge_expired(batch_size=2)

        self.assertEqual(removed, 2)
        remaining = {
            row[0] for row in self.db.execute(
                "SELECT principal_digest FROM auth_attempt_limits"
            ).fetchall()
        }
        self.assertEqual(remaining, expected_remaining)
        self.assertFalse(self.db.in_transaction)


    def test_bounded_purge_respects_caller_rollback_and_keeps_active_lockout(self):
        limiter = SqliteAuthRateLimiter(
            self.db, self.secret, max_attempts=2, window_seconds=60,
            lockout_seconds=120, clock=lambda: self.now[0],
        )
        expired = ("purge-old-a", "purge-old-b", "purge-old-c")
        for principal in expired:
            limiter.record_failure(principal)
        limiter.record_failure("still-blocked")
        limiter.record_failure("still-blocked")

        self.now[0] = 1_061.0
        self.db.execute("BEGIN IMMEDIATE")
        removed = limiter.purge_expired_in_transaction(batch_size=2)
        self.assertEqual(removed, 2)
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

        # Caller rollback restores the bounded delete; the active lockout is
        # never selected as expired even though its failure window is old.
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM auth_attempt_limits").fetchone()[0],
            4,
        )
        self.db.execute("BEGIN IMMEDIATE")
        removed = limiter.purge_expired_in_transaction(batch_size=2)
        self.assertEqual(removed, 2)
        self.db.commit()

        remaining = self.db.execute(
            "SELECT principal_digest, blocked_until FROM auth_attempt_limits"
        ).fetchall()
        self.assertEqual(len(remaining), 2)
        self.assertEqual(
            sum(row[1] is not None and row[1] > self.now[0] for row in remaining),
            1,
        )
        self.assertTrue(self.db.in_transaction is False)

    def test_lockout_expires_at_exact_deadline_and_starts_fresh_window(self):
        for _ in range(self.limiter.max_attempts):
            self.limiter.record_failure("deadline-principal")

        digest = self.limiter._principal_digest("deadline-principal")
        row = self.db.execute(
            "SELECT window_started_at, attempt_count, blocked_until "
            "FROM auth_attempt_limits WHERE principal_digest = ?",
            (digest,),
        ).fetchone()
        self.assertEqual(row, (1_000.0, 3, 1_030.0))

        self.now[0] = 1_029.999
        with self.assertRaises(AuthenticationRateLimited):
            self.limiter.check_allowed("deadline-principal")
        self.assertEqual(
            self.db.execute(
                "SELECT blocked_until FROM auth_attempt_limits "
                "WHERE principal_digest = ?",
                (digest,),
            ).fetchone(),
            (1_030.0,),
        )

        # The exact deadline is expired: check_allowed must clear the old
        # bucket atomically and allow a new failure window to begin.
        self.now[0] = 1_030.0
        self.limiter.check_allowed("deadline-principal")
        self.assertIsNone(
            self.db.execute(
                "SELECT 1 FROM auth_attempt_limits WHERE principal_digest = ?",
                (digest,),
            ).fetchone()
        )
        self.assertEqual(self.limiter.record_failure("deadline-principal"), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT window_started_at, attempt_count, blocked_until "
                "FROM auth_attempt_limits WHERE principal_digest = ?",
                (digest,),
            ).fetchone(),
            (1_030.0, 1, None),
        )
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()
