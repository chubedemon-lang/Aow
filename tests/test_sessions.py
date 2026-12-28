"""Tests for synthetic session isolation, not APK protocol."""
import sqlite3
import threading
import tempfile
import unittest
from pathlib import Path

from server.mock import Domain
from server.sessions import SessionError, SessionManager


class HostileToken(str):
    def __hash__(self):
        raise AssertionError("custom token hash must not run")

    def encode(self, *args, **kwargs):
        raise AssertionError("custom token encode must not run")


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.domain = Domain(Path(self.tmp.name) / "state.sqlite3")
        self.now = 100.0
        self.sessions = SessionManager(ttl_seconds=10, clock=lambda: self.now)

    def test_ownership_and_isolation(self):
        alice = self.domain.create_character("alice", "Alice")["id"]
        bob = self.domain.create_character("bob", "Bob")["id"]
        with self.domain.connection() as db:
            alice_account = db.execute("SELECT account_id FROM characters WHERE id=?", (alice,)).fetchone()[0]
            bob_account = db.execute("SELECT account_id FROM characters WHERE id=?", (bob,)).fetchone()[0]
        token = self.sessions.issue(alice_account)
        other = self.sessions.issue(bob_account)
        self.assertEqual(self.sessions.require_character(token, alice, self.domain), alice)
        with self.assertRaises(SessionError):
            self.sessions.require_character(token, bob, self.domain)
        with self.assertRaises(SessionError):
            self.sessions.require_character(other, alice, self.domain)
        with self.assertRaises(SessionError):
            self.sessions.require_character("forged", alice, self.domain)

    def test_require_character_closes_connection_on_success_and_rejection(self):
        alice = self.domain.create_character("alice", "Alice")["id"]
        bob = self.domain.create_character("bob", "Bob")["id"]
        with self.domain.connection() as db:
            alice_account = db.execute(
                "SELECT account_id FROM characters WHERE id=?", (alice,)
            ).fetchone()[0]

        token = self.sessions.issue(alice_account)
        original_connect = self.domain.connect
        opened = []

        def tracked_connect():
            connection = original_connect()
            opened.append(connection)
            return connection

        self.domain.connect = tracked_connect
        self.assertEqual(
            self.sessions.require_character(token, alice, self.domain), alice
        )
        with self.assertRaises(SessionError):
            self.sessions.require_character(token, bob, self.domain)

        self.assertEqual(len(opened), 2)
        for connection in opened:
            with self.subTest(connection=connection):
                with self.assertRaises(sqlite3.ProgrammingError):
                    connection.execute("SELECT 1")

    def test_revoke_waits_for_inflight_character_ownership_check(self):
        character_id = self.domain.create_character("alice", "Alice")["id"]
        with self.domain.connection() as db:
            account_id = db.execute(
                "SELECT account_id FROM characters WHERE id=?", (character_id,)
            ).fetchone()[0]
        token = self.sessions.issue(account_id)

        original_connect = self.domain.connect
        connect_started = threading.Event()
        release_connect = threading.Event()
        revoke_started = threading.Event()
        revoke_finished = threading.Event()
        results = []
        errors = []

        def blocked_connect():
            connect_started.set()
            if not release_connect.wait(timeout=2.0):
                raise RuntimeError("test connection release timed out")
            return original_connect()

        self.domain.connect = blocked_connect

        def authorize():
            try:
                results.append(
                    self.sessions.require_character(token, character_id, self.domain)
                )
            except BaseException as exc:
                errors.append(exc)

        def revoke():
            revoke_started.set()
            self.sessions.revoke(token)
            revoke_finished.set()

        authorize_thread = threading.Thread(target=authorize)
        revoke_thread = threading.Thread(target=revoke)
        try:
            authorize_thread.start()
            self.assertTrue(connect_started.wait(timeout=1.0))
            revoke_thread.start()
            self.assertTrue(revoke_started.wait(timeout=1.0))
            self.assertFalse(revoke_finished.wait(timeout=0.05))
            release_connect.set()
            authorize_thread.join(timeout=2.0)
            revoke_thread.join(timeout=2.0)

            self.assertFalse(authorize_thread.is_alive())
            self.assertFalse(revoke_thread.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(results, [character_id])
            self.assertTrue(revoke_finished.is_set())
            with self.assertRaises(SessionError):
                self.sessions.resolve(token)
        finally:
            release_connect.set()
            if authorize_thread.is_alive():
                authorize_thread.join(timeout=1.0)
            if revoke_thread.is_alive():
                revoke_thread.join(timeout=1.0)

    def test_revoke_all_waits_for_inflight_character_ownership_check(self):
        character_id = self.domain.create_character("alice", "Alice")["id"]
        with self.domain.connection() as db:
            account_id = db.execute(
                "SELECT account_id FROM characters WHERE id=?", (character_id,)
            ).fetchone()[0]
        token = self.sessions.issue(account_id)
        other_token = self.sessions.issue(account_id + 1000)

        original_connect = self.domain.connect
        connect_started = threading.Event()
        release_connect = threading.Event()
        revoke_started = threading.Event()
        revoke_finished = threading.Event()
        authorization_results = []
        authorization_errors = []
        revoked_counts = []

        def blocked_connect():
            connect_started.set()
            if not release_connect.wait(timeout=2.0):
                raise RuntimeError("test connection release timed out")
            return original_connect()

        self.domain.connect = blocked_connect

        def authorize():
            try:
                authorization_results.append(
                    self.sessions.require_character(token, character_id, self.domain)
                )
            except BaseException as exc:
                authorization_errors.append(exc)

        def revoke_all():
            revoke_started.set()
            revoked_counts.append(
                self.sessions.revoke_all_for_account(account_id)
            )
            revoke_finished.set()

        authorize_thread = threading.Thread(target=authorize)
        revoke_thread = threading.Thread(target=revoke_all)
        try:
            authorize_thread.start()
            self.assertTrue(connect_started.wait(timeout=1.0))
            revoke_thread.start()
            self.assertTrue(revoke_started.wait(timeout=1.0))

            # Account-wide revocation must linearize after the in-flight
            # ownership check because both operations share the manager lock.
            self.assertFalse(revoke_finished.wait(timeout=0.05))
            release_connect.set()
            authorize_thread.join(timeout=2.0)
            revoke_thread.join(timeout=2.0)

            self.assertFalse(authorize_thread.is_alive())
            self.assertFalse(revoke_thread.is_alive())
            self.assertEqual(authorization_errors, [])
            self.assertEqual(authorization_results, [character_id])
            self.assertEqual(revoked_counts, [2])
            self.assertTrue(revoke_finished.is_set())
            with self.assertRaises(SessionError):
                self.sessions.resolve(token)
            with self.assertRaises(SessionError):
                self.sessions.resolve(other_token)
        finally:
            release_connect.set()
            if authorize_thread.is_alive():
                authorize_thread.join(timeout=1.0)
            if revoke_thread.is_alive():
                revoke_thread.join(timeout=1.0)

    def test_expiry_revoke_and_purge(self):
        token = self.sessions.issue(1)
        self.assertEqual(self.sessions.resolve(token), 1)
        self.now = 110.0
        with self.assertRaises(SessionError):
            self.sessions.resolve(token)
        token = self.sessions.issue(1)
        self.sessions.revoke(token)
        with self.assertRaises(SessionError):
            self.sessions.resolve(token)
        self.sessions.issue(2)
        self.now = 121.0
        self.assertEqual(self.sessions.purge_expired(), 1)

    def test_revoke_all_for_account_removes_only_that_accounts_sessions(self):
        alice_expiring = self.sessions.issue(101)
        self.now = 101.0
        alice_active = self.sessions.issue(101)
        bob_active = self.sessions.issue(202)
        self.now = 110.0  # Only Alice's first token has expired; it is not yet purged.

        self.assertEqual(self.sessions.revoke_all_for_account(101), 2)
        self.assertEqual(self.sessions.revoke_all_for_account(101), 0)
        with self.assertRaises(SessionError):
            self.sessions.resolve(alice_active)
        with self.assertRaises(SessionError):
            self.sessions.resolve(alice_expiring)
        self.assertEqual(self.sessions.resolve(bob_active), 202)

    def test_revoke_all_for_account_rejects_invalid_ids_without_mutation(self):
        token = self.sessions.issue(303)
        for account_id in (True, 0, -1, "303", 1.0):
            with self.subTest(account_id=account_id):
                with self.assertRaisesRegex(ValueError, "invalid account id"):
                    self.sessions.revoke_all_for_account(account_id)
        self.assertEqual(self.sessions.resolve(token), 303)

    def test_input_validation(self):
        for value in (True, 0, -1, "1"):
            with self.assertRaises(ValueError):
                self.sessions.issue(value)
        with self.assertRaises(ValueError):
            SessionManager(ttl_seconds=0)
        with self.assertRaises(SessionError):
            self.sessions.resolve(None)
        token = self.sessions.issue(1)
        for value in (True, 0, "1"):
            with self.assertRaises(SessionError):
                self.sessions.require_character(token, value, self.domain)

    def test_rejects_str_subclasses_before_hash_or_encode_hooks(self):
        token = self.sessions.issue(9)
        hostile = HostileToken(token)

        with self.assertRaises(SessionError):
            self.sessions.resolve(hostile)
        self.sessions.revoke(hostile)
        self.assertEqual(self.sessions.resolve(token), 9)

    def test_clock_must_be_callable(self):
        with self.assertRaisesRegex(ValueError, "clock must be callable"):
            SessionManager(clock=123)

    def test_issue_rejects_invalid_clock_values_without_creating_sessions(self):
        class HostileInt(int):
            def __float__(self):
                raise AssertionError("custom numeric conversion must not run")

        class HostileFloat(float):
            def __float__(self):
                raise AssertionError("custom numeric conversion must not run")

        invalid_values = (
            True, -1, float("nan"), float("inf"), float("-inf"), "100",
            HostileInt(100), HostileFloat(100.0),
        )
        for value in invalid_values:
            with self.subTest(value_type=type(value).__name__, value=str(value)):
                manager = SessionManager(clock=lambda value=value: value)
                with self.assertRaises(SessionError):
                    manager.issue(1)
                self.assertEqual(manager._sessions, {})

    def test_clock_exception_fails_closed_without_consuming_session(self):
        token = self.sessions.issue(7)

        def broken_clock():
            raise RuntimeError("private clock detail")

        self.sessions.clock = broken_clock
        with self.assertRaisesRegex(SessionError, "session clock failed"):
            self.sessions.resolve(token)

        self.sessions.clock = lambda: self.now
        self.assertEqual(self.sessions.resolve(token), 7)

    def test_clock_rollback_cannot_extend_or_purge_sessions(self):
        token = self.sessions.issue(8)
        self.now = 99.0

        with self.assertRaisesRegex(SessionError, "moved backwards"):
            self.sessions.resolve(token)
        with self.assertRaisesRegex(SessionError, "moved backwards"):
            self.sessions.purge_expired()
        self.assertEqual(len(self.sessions._sessions), 1)

        self.now = 100.0
        self.assertEqual(self.sessions.resolve(token), 8)

    def test_unrepresentable_expiry_does_not_issue_a_token(self):
        manager = SessionManager(ttl_seconds=10 ** 400, clock=lambda: 1.0)
        with self.assertRaisesRegex(SessionError, "expiry is not representable"):
            manager.issue(9)
        self.assertEqual(manager._sessions, {})

    def test_float_precision_cannot_create_an_immediately_expired_session(self):
        manager = SessionManager(ttl_seconds=10, clock=lambda: 1e308)
        with self.assertRaisesRegex(SessionError, "expiry does not advance the clock"):
            manager.issue(9)
        self.assertEqual(manager._sessions, {})


if __name__ == "__main__":
    unittest.main()
