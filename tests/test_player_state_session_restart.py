"""Restart authorization regressions for synthetic player state only."""
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_player_state_service import (
    SqliteAuthorizedPlayerStateService,
)


class PlayerStateSessionRestartTests(unittest.TestCase):
    def test_revoked_session_cannot_read_player_snapshot_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "player.sqlite3")
            now = [5000.0]
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            db.execute(
                "CREATE TABLE characters (id INTEGER PRIMARY KEY, "
                "account_id INTEGER NOT NULL)"
            )
            db.execute(
                "INSERT INTO characters(id, account_id) VALUES (101, 1)"
            )
            service = SqliteAuthorizedPlayerStateService(
                db, ttl_seconds=300, clock=lambda: now[0]
            )
            token = service.sessions.issue(1)
            service.create_snapshot(
                token, 101, level=4, experience=125, currency=80
            )
            changed = service.apply(
                token, 101, "durable-player-award", 0,
                experience_delta=25, currency_delta=-5,
            )
            self.assertEqual(changed.snapshot.revision, 1)
            self.assertTrue(service.sessions.revoke(token))
            db.close()

            reopened = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                restored = SqliteAuthorizedPlayerStateService(
                    reopened, ttl_seconds=300, clock=lambda: now[0]
                )
                with self.assertRaises(SessionError):
                    restored.get_snapshot(token, 101)

                row = reopened.execute(
                    "SELECT level, experience, currency, revision "
                    "FROM player_state_snapshots WHERE character_id='101'"
                ).fetchone()
                self.assertEqual(row, (4, 150, 75, 1))
                self.assertEqual(
                    reopened.execute(
                        "SELECT count(*) FROM player_state_mutations"
                    ).fetchone()[0],
                    1,
                )
                self.assertFalse(reopened.in_transaction)
            finally:
                reopened.close()

    def test_active_session_can_read_same_player_snapshot_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "player.sqlite3")
            now = [7000.0]
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            db.execute(
                "CREATE TABLE characters (id INTEGER PRIMARY KEY, "
                "account_id INTEGER NOT NULL)"
            )
            db.execute(
                "INSERT INTO characters(id, account_id) VALUES (202, 2)"
            )
            service = SqliteAuthorizedPlayerStateService(
                db, ttl_seconds=300, clock=lambda: now[0]
            )
            token = service.sessions.issue(2)
            expected = service.create_snapshot(
                token, 202, level=7, experience=900, currency=40
            )
            db.close()

            reopened = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                restored = SqliteAuthorizedPlayerStateService(
                    reopened, ttl_seconds=300, clock=lambda: now[0]
                )
                self.assertEqual(
                    restored.get_snapshot(token, 202), expected
                )
                self.assertFalse(reopened.in_transaction)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
