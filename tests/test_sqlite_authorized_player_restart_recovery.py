"""Restart recovery tests for synthetic authorized player persistence.

These tests exercise local SQLite durability only; they do not model the AOW
APK login protocol or claim wire compatibility.
"""
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_player_state_service import (
    SqliteAuthorizedPlayerStateService,
)
from server.sqlite_player_state_store import PlayerSnapshot


class AuthorizedPlayerRestartRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "restart.sqlite3")
        self.now = [10_000.0]

    def connect(self):
        return sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )

    def initialize(self):
        db = self.connect()
        db.execute(
            """CREATE TABLE characters (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL
            )"""
        )
        db.execute(
            "INSERT INTO characters(id, account_id) VALUES (?, ?)",
            (41, 7),
        )
        service = SqliteAuthorizedPlayerStateService(
            db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        return db, service

    def reopen_service(self):
        db = self.connect()
        return db, SqliteAuthorizedPlayerStateService(
            db, ttl_seconds=300, clock=lambda: self.now[0]
        )

    def test_active_session_and_player_snapshot_survive_process_restart(self):
        db, service = self.initialize()
        token = service.sessions.issue(7)
        service.create_snapshot(
            token, 41, level=8, experience=125, currency=900
        )
        mutation = service.apply(
            token, 41, "restart-award-1", 0,
            experience_delta=25, currency_delta=-40,
        )
        expected = PlayerSnapshot("41", 8, 150, 860, 1)
        self.assertEqual(mutation.snapshot, expected)
        db.close()

        reopened_db, reopened = self.reopen_service()
        self.addCleanup(reopened_db.close)
        self.assertEqual(reopened.sessions.resolve(token), 7)
        self.assertEqual(reopened.get_snapshot(token, 41), expected)
        replay = reopened.apply(
            token, 41, "restart-award-1", 0,
            experience_delta=25, currency_delta=-40,
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, expected)

    def test_revocation_survives_process_restart(self):
        db, service = self.initialize()
        token = service.sessions.issue(7)
        service.create_snapshot(token, 41, currency=55)
        self.assertTrue(service.sessions.revoke(token))
        db.close()

        reopened_db, reopened = self.reopen_service()
        self.addCleanup(reopened_db.close)
        with self.assertRaises(SessionError):
            reopened.get_snapshot(token, 41)
        self.assertEqual(
            reopened_db.execute(
                "SELECT currency FROM player_state_snapshots WHERE character_id='41'"
            ).fetchone()[0],
            55,
        )


if __name__ == "__main__":
    unittest.main()
