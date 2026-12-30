"""Revoked-session coverage for synthetic authorized map operations only."""
import sqlite3
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_map_position_service import (
    SqliteAuthorizedMapPositionService,
)
from server.synthetic_map_position import MapPosition, Position


class RevokedMapSessionTests(unittest.TestCase):
    def test_revoked_session_cannot_read_or_mutate_map_position(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.execute(
            "CREATE TABLE characters ("
            "id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        db.execute(
            "INSERT INTO characters(id, account_id) VALUES (101, 1)"
        )
        service = SqliteAuthorizedMapPositionService(
            db, ttl_seconds=30, clock=lambda: 2000.0
        )
        token = service.sessions.issue(1)
        service.create_position(token, 101)
        service.enter_map(token, 101, "enter-before-revoke", 0, 7, 10, 20)

        self.assertTrue(service.sessions.revoke(token))

        attempts = (
            lambda: service.get_position(token, 101),
            lambda: service.move(token, 101, "move-after-revoke", 1, 7, 11, 20),
            lambda: service.move_validated(
                token, 101, "validated-after-revoke", 1, 7, 11, 20,
                max_speed=1, elapsed_seconds=1.0,
            ),
            lambda: service.leave_map(
                token, 101, "leave-after-revoke", 1, 7
            ),
        )
        for attempt in attempts:
            with self.subTest(attempt=attempt), self.assertRaises(SessionError):
                attempt()

        self.assertEqual(
            service.positions.get("101"),
            MapPosition(7, Position(10, 20), 1),
        )
        self.assertEqual(
            service.positions.verify_integrity(),
            {"snapshots": 1, "mutations": 1},
        )


if __name__ == "__main__":
    unittest.main()
