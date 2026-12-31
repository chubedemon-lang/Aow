"""Atomic current-map read model tests; synthetic local SQLite only."""
import sqlite3
import unittest

from server.sessions import SessionError
from server.sqlite_map_capacity_store import MapCapacityStoreError
from server.sqlite_authorized_map_service import (
    AuthorizedCurrentMapSnapshot,
    AuthorizedMapOccupancySnapshot,
    SqliteAuthorizedMapService,
)
from server.synthetic_map_position import MapPosition, Position


class AuthorizedCurrentMapReadModelTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute(
            "CREATE TABLE characters (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        self.db.executemany(
            "INSERT INTO characters(id, account_id) VALUES (?, ?)",
            ((101, 1), (202, 2)),
        )
        self.service = SqliteAuthorizedMapService(
            self.db, ttl_seconds=30, clock=lambda: 1000.0
        )
        self.owner = self.service.sessions.issue(1)
        self.other = self.service.sessions.issue(2)

    def test_unplaced_character_returns_position_without_occupancy(self):
        self.service.create_position(self.owner, 101)
        result = self.service.get_current_map_snapshot(self.owner, 101)
        self.assertEqual(
            result,
            AuthorizedCurrentMapSnapshot(MapPosition(), None),
        )
        self.assertFalse(self.db.in_transaction)

    def test_position_and_occupancy_are_returned_as_one_read_model(self):
        self.service.configure_map_capacity(7, 3)
        self.service.create_position(self.owner, 101)
        self.service.create_position(self.other, 202)
        self.service.enter(self.owner, 101, "read-model-a", 0, 7, 4, -2)
        self.service.enter(self.other, 202, "read-model-b", 0, 7, 8, 9)

        result = self.service.get_current_map_snapshot(self.owner, 101)
        self.assertEqual(
            result.position, MapPosition(7, Position(4, -2), 1)
        )
        self.assertEqual(
            result.occupancy, AuthorizedMapOccupancySnapshot(7, 3, 2)
        )
        self.assertFalse(hasattr(result.occupancy, "members"))
        self.assertFalse(self.db.in_transaction)

    def test_unconfigured_map_keeps_position_and_has_no_occupancy(self):
        self.service.create_position(self.owner, 101)
        self.service.enter(self.owner, 101, "read-model-unconfigured", 0, 9, 1, 2)
        result = self.service.get_current_map_snapshot(self.owner, 101)
        self.assertEqual(result.position, MapPosition(9, Position(1, 2), 1))
        self.assertIsNone(result.occupancy)

    def test_foreign_session_cannot_read_current_map_state(self):
        self.service.create_position(self.owner, 101)
        with self.assertRaises(SessionError):
            self.service.get_current_map_snapshot(self.other, 101)
        self.assertFalse(self.db.in_transaction)

    def test_stale_membership_for_another_map_fails_closed(self):
        self.service.configure_map_capacity(7, 3)
        self.service.create_position(self.owner, 101)
        self.service.enter(self.owner, 101, "read-model-stale", 0, 7, 4, -2)

        # Simulate a corrupted projection that still lists this character,
        # but under a map different from the authoritative position snapshot.
        self.db.execute(
            "UPDATE map_capacity_members SET map_id=? WHERE character_id=?",
            (8, "101"),
        )

        with self.assertRaises(MapCapacityStoreError):
            self.service.get_current_map_snapshot(self.owner, 101)
        self.assertFalse(self.db.in_transaction)


    def test_missing_current_membership_fails_closed_and_releases_transaction(self):
        self.service.configure_map_capacity(7, 3)
        self.service.create_position(self.owner, 101)
        self.service.enter(self.owner, 101, "read-model-corrupt", 0, 7, 4, -2)
        self.db.execute(
            "DELETE FROM map_capacity_members WHERE character_id=?",
            ("101",),
        )

        with self.assertRaises(MapCapacityStoreError):
            self.service.get_current_map_snapshot(self.owner, 101)
        self.assertFalse(self.db.in_transaction)

    def test_revoked_session_cannot_read_current_map_or_occupancy(self):
        self.service.configure_map_capacity(7, 2)
        self.service.create_position(self.owner, 101)
        self.service.enter(self.owner, 101, "revoked-read-model-enter", 0, 7, 4, -2)

        self.assertTrue(self.service.sessions.revoke(self.owner))

        attempts = (
            lambda: self.service.get_current_map_snapshot(self.owner, 101),
            lambda: self.service.get_current_occupancy_snapshot(self.owner, 101),
            lambda: self.service.get_occupancy_snapshot(self.owner, 101, 7),
        )
        for attempt in attempts:
            with self.subTest(attempt=attempt), self.assertRaises(SessionError):
                attempt()
            self.assertFalse(self.db.in_transaction)

        # Revocation must not alter the durable position or occupancy projection.
        self.assertEqual(
            self.service.positions.get("101"),
            MapPosition(7, Position(4, -2), 1),
        )
        self.assertEqual(self.service.capacities.members(7), frozenset({"101"}))


if __name__ == "__main__":
    unittest.main()
