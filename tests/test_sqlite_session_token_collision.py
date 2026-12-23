"""Collision rollback tests for durable synthetic sessions, not APK login tests."""
import sqlite3
import unittest
from unittest.mock import patch

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class SqliteSessionTokenCollisionTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.now = 50_000.0
        self.store = SqliteSessionStore(
            self.db, ttl_seconds=120, clock=lambda: self.now
        )

    def test_public_issue_rolls_back_token_digest_collision(self):
        existing = self.store.issue(101)
        with patch("server.sqlite_session_store.secrets.token_urlsafe",
                   return_value=existing):
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.issue(202)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(existing), 101)
        self.assertEqual(
            self.db.execute(
                "SELECT account_id FROM durable_sessions"
            ).fetchall(),
            [(101,)],
        )

    def test_transactional_issue_leaves_rollback_to_caller_on_collision(self):
        existing = self.store.issue(303)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            with patch("server.sqlite_session_store.secrets.token_urlsafe",
                       return_value=existing):
                with self.assertRaises(sqlite3.IntegrityError):
                    self.store.issue_in_transaction(404)

            self.assertTrue(self.db.in_transaction)
            self.assertEqual(
                self.db.execute(
                    "SELECT account_id FROM durable_sessions"
                ).fetchall(),
                [(303,)],
            )
        finally:
            self.db.rollback()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.store.resolve(existing), 303)

    def test_transactional_collision_preserves_callers_work_for_commit(self):
        existing = self.store.issue(505)
        self.db.execute(
            "CREATE TABLE caller_audit (event TEXT PRIMARY KEY)"
        )
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute(
            "INSERT INTO caller_audit(event) VALUES (?)", ("before",)
        )

        with patch("server.sqlite_session_store.secrets.token_urlsafe",
                   return_value=existing):
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.issue_in_transaction(606)

        self.assertTrue(self.db.in_transaction)
        self.db.execute(
            "INSERT INTO caller_audit(event) VALUES (?)", ("after",)
        )
        self.db.commit()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT event FROM caller_audit ORDER BY event"
            ).fetchall(),
            [("after",), ("before",)],
        )
        self.assertEqual(self.store.resolve(existing), 505)
        self.assertEqual(
            self.db.execute(
                "SELECT account_id FROM durable_sessions ORDER BY account_id"
            ).fetchall(),
            [(505,)],
        )


    def test_rotation_collision_rolls_back_savepoint_but_preserves_caller_transaction(self):
        existing = self.store.issue(707)
        self.db.execute(
            "CREATE TABLE caller_audit (event TEXT PRIMARY KEY)"
        )
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute(
            "INSERT INTO caller_audit(event) VALUES (?)", ("before",)
        )

        with patch("server.sqlite_session_store.secrets.token_urlsafe",
                   return_value=existing):
            with self.assertRaises(sqlite3.IntegrityError):
                self.store.rotate_in_transaction(existing)

        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT token_hash FROM durable_sessions"
            ).fetchall(),
            [(self.store._digest(existing),)],
        )
        self.db.execute(
            "INSERT INTO caller_audit(event) VALUES (?)", ("after",)
        )
        self.db.commit()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT event FROM caller_audit ORDER BY event"
            ).fetchall(),
            [("after",), ("before",)],
        )
        self.assertEqual(self.store.resolve(existing), 707)
        self.assertEqual(
            self.db.execute(
                "SELECT account_id FROM durable_sessions"
            ).fetchall(),
            [(707,)],
        )


    def test_rotation_rejections_preserve_caller_transaction(self):
        existing = self.store.issue(808)
        missing = "M" * 43
        self.db.execute(
            "CREATE TABLE caller_audit (event TEXT PRIMARY KEY)"
        )

        for label, candidate, now in (
            ("missing", missing, 50_000.0),
            ("expired", existing, 50_120.0),
        ):
            with self.subTest(reason=label):
                self.now = now
                self.db.execute("BEGIN IMMEDIATE")
                self.db.execute(
                    "INSERT INTO caller_audit(event) VALUES (?)",
                    (label + "-before",),
                )

                with self.assertRaises(SessionError):
                    self.store.rotate_in_transaction(candidate)

                self.assertTrue(self.db.in_transaction)
                self.assertEqual(
                    self.db.execute(
                        "SELECT account_id FROM durable_sessions"
                    ).fetchall(),
                    [(808,)],
                )
                self.db.execute(
                    "INSERT INTO caller_audit(event) VALUES (?)",
                    (label + "-after",),
                )
                self.db.commit()
                self.assertFalse(self.db.in_transaction)

        self.assertEqual(
            self.db.execute(
                "SELECT event FROM caller_audit ORDER BY event"
            ).fetchall(),
            [
                ("expired-after",),
                ("expired-before",),
                ("missing-after",),
                ("missing-before",),
            ],
        )
        self.assertEqual(
            self.db.execute(
                "SELECT account_id FROM durable_sessions"
            ).fetchall(),
            [(808,)],
        )


if __name__ == "__main__":
    unittest.main()
