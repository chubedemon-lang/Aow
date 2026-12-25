"""Current-map occupancy reads use only synthetic local SQLite state."""
import sqlite3
import unittest

from server.sqlite_authorized_map_service import (
    AuthorizedMapOccupancySnapshot,
    SqliteAuthorizedMapService,
)
from server.sessions import SessionError


class CurrentMapOccupancyTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute(
            "CREATE TABLE characters (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        self.db.executemany(
            "INSERT INTO characters(id, account_id) VALUES (?, ?)",
            ((11, 1), (22, 2)),
        )
        self.now = [1000.0]
        self.service = SqliteAuthorizedMapService(
            self.db, ttl_seconds=60, clock=lambda: self.now[0]
        )
        self.owner_token = self.service.sessions.issue(1)
        self.other_token = self.service.sessions.issue(2)

    def test_unplaced_character_has_no_current_occupancy(self):
        self.service.create_position(self.owner_token, 11)
        self.assertIsNone(
            self.service.get_current_occupancy_snapshot(self.owner_token, 11)
        )
        self.assertFalse(self.db.in_transaction)

    def test_current_map_is_derived_and_occupancy_is_bounded(self):
        self.service.configure_map_capacity(7, 3)
        self.service.create_position(self.owner_token, 11)
        self.service.create_position(self.other_token, 22)
        self.service.enter(self.owner_token, 11, "enter-owner", 0, 7, 1, 2)
        self.service.enter(self.other_token, 22, "enter-other", 0, 7, 3, 4)

        result = self.service.get_current_occupancy_snapshot(
            self.owner_token, 11
        )
        self.assertEqual(result, AuthorizedMapOccupancySnapshot(7, 3, 2))
        self.assertFalse(hasattr(result, "members"))
        self.assertFalse(self.db.in_transaction)

    def test_current_map_read_requires_valid_session_and_ownership(self):
        self.service.create_position(self.owner_token, 11)
        self.service.enter(self.owner_token, 11, "enter-owner", 0, 7, 1, 2)

        with self.assertRaises(SessionError):
            self.service.get_current_occupancy_snapshot(self.other_token, 11)
        self.service.sessions.revoke(self.owner_token)
        with self.assertRaises(SessionError):
            self.service.get_current_occupancy_snapshot(self.owner_token, 11)
        self.assertFalse(self.db.in_transaction)


    def test_current_occupancy_follows_leave_and_reentry_to_another_map(self):
        self.service.configure_map_capacity(7, 2)
        self.service.configure_map_capacity(8, 4)
        self.service.create_position(self.owner_token, 11)
        self.service.enter(self.owner_token, 11, "transition-enter-a", 0, 7, 1, 2)

        left = self.service.leave(
            self.owner_token, 11, "transition-leave-a", 1, 7
        )
        self.assertEqual(left.snapshot.map_id, None)
        self.assertIsNone(
            self.service.get_current_occupancy_snapshot(self.owner_token, 11)
        )

        self.service.enter(
            self.owner_token, 11, "transition-enter-b", 2, 8, 5, 6
        )
        result = self.service.get_current_occupancy_snapshot(
            self.owner_token, 11
        )
        self.assertEqual(result, AuthorizedMapOccupancySnapshot(8, 4, 1))
        self.assertEqual(self.service.capacities.members(7), frozenset())
        self.assertEqual(self.service.capacities.members(8), frozenset({"11"}))
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()
