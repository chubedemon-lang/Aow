"""Restart recovery tests for synthetic authorized map movement.

These tests exercise durable local SQLite behavior only; map IDs, coordinates
and movement rules are caller-supplied synthetic values, not AOW APK semantics.
"""
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_map_service import SqliteAuthorizedMapService
from server.sqlite_map_position_store import MapPositionOperationConflict
from server.synthetic_map_position import MapPosition, Position


class AuthorizedMapMovementRestartTests(unittest.TestCase):
    def test_replay_after_reopen_returns_original_receipt_without_reapplying(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "map-restart.sqlite3")
            now = [1000.0]
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            db.execute(
                """CREATE TABLE characters (
                    id INTEGER PRIMARY KEY,
                    account_id INTEGER NOT NULL
                )"""
            )
            db.execute(
                "INSERT INTO characters(id, account_id) VALUES (101, 1)"
            )
            service = SqliteAuthorizedMapService(
                db, ttl_seconds=30, clock=lambda: now[0]
            )
            token = service.sessions.issue(1)
            service.create_position(token, 101)

            original = service.enter(
                token, 101, "enter-once", 0, 7, 10, -4
            )
            self.assertEqual(
                original.snapshot, MapPosition(7, Position(10, -4), 1)
            )
            later = service.move(
                token, 101, "move-later", 1, 7, 12, -3
            )
            self.assertEqual(
                later.snapshot, MapPosition(7, Position(12, -3), 2)
            )
            db.close()

            reopened = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                recovered = SqliteAuthorizedMapService(
                    reopened, ttl_seconds=30, clock=lambda: now[0]
                )
                replay = recovered.enter(
                    token, 101, "enter-once", 0, 7, 10, -4
                )
                self.assertTrue(replay.replayed)
                self.assertEqual(replay.snapshot, original.snapshot)
                self.assertEqual(
                    recovered.get_position(token, 101), later.snapshot
                )

                with self.assertRaises(MapPositionOperationConflict):
                    recovered.enter(
                        token, 101, "enter-once", 0, 7, 99, 100
                    )

                self.assertEqual(
                    recovered.get_position(token, 101), later.snapshot
                )
                self.assertEqual(
                    reopened.execute(
                        "SELECT count(*) FROM map_position_mutations"
                    ).fetchone()[0],
                    2,
                )
                recovered.positions.verify_integrity()
                self.assertFalse(reopened.in_transaction)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
