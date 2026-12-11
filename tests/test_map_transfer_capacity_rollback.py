"""Capacity rollback across the supported leave/enter map lifecycle.

Map IDs, coordinates and capacity are local test fixtures, not AOW semantics.
The synthetic position API has no atomic cross-map transfer operation:
move() is same-map only; a map change is leave() followed by enter().
"""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_authorized_map_service import SqliteAuthorizedMapService
from server.sqlite_map_capacity_store import MapCapacityExceeded
from server.sqlite_map_position_store import MapPositionStoreError
from server.synthetic_map_position import MapPosition, Position


class MapTransferCapacityRollbackTests(unittest.TestCase):
    def test_wrong_map_move_is_rejected_and_full_reentry_rolls_back(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "map-transfer.sqlite3")
            now = [1000.0]
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                db.execute(
                    """CREATE TABLE characters (
                        id INTEGER PRIMARY KEY,
                        account_id INTEGER NOT NULL
                    )"""
                )
                db.executemany(
                    "INSERT INTO characters(id, account_id) VALUES (?, ?)",
                    ((101, 1), (202, 2)),
                )
                service = SqliteAuthorizedMapService(
                    db, ttl_seconds=30, clock=lambda: now[0],
                    map_capacities={7: 1, 8: 1},
                )
                owner = service.sessions.issue(1)
                occupant = service.sessions.issue(2)
                service.create_position(owner, 101)
                service.create_position(occupant, 202)

                source = service.enter(owner, 101, "source-enter", 0, 7, 1, 2)
                destination = service.enter(
                    occupant, 202, "destination-enter", 0, 8, 3, 4
                )
                self.assertEqual(source.snapshot, MapPosition(7, Position(1, 2), 1))
                self.assertEqual(
                    destination.snapshot, MapPosition(8, Position(3, 4), 1)
                )

                # move() is intentionally same-map only; it must not silently
                # turn a coordinate move into a cross-map transition.
                with self.assertRaisesRegex(
                    MapPositionStoreError, "expected map"
                ):
                    service.move(owner, 101, "wrong-map-move", 1, 8, 5, 6)
                self.assertEqual(
                    service.get_position(owner, 101),
                    MapPosition(7, Position(1, 2), 1),
                )
                self.assertIsNone(db.execute(
                    "SELECT request_id FROM map_position_mutations WHERE request_id=?",
                    ("wrong-map-move",),
                ).fetchone())
                self.assertEqual(service.capacities.members(7), frozenset({"101"}))
                self.assertEqual(service.capacities.members(8), frozenset({"202"}))

                # The supported map-change lifecycle is leave then enter.
                service.leave(owner, 101, "leave-source", 1, 7)
                self.assertEqual(service.capacities.members(7), frozenset())
                self.assertEqual(service.get_position(owner, 101), MapPosition(revision=2))

                # Re-entry is rejected while the destination remains full.
                # The failed enter must roll back its position mutation/receipt.
                with self.assertRaises(MapCapacityExceeded):
                    service.enter(owner, 101, "blocked-destination-enter", 2, 8, 5, 6)
                self.assertEqual(
                    service.get_position(owner, 101), MapPosition(revision=2)
                )
                self.assertEqual(service.capacities.members(7), frozenset())
                self.assertEqual(service.capacities.members(8), frozenset({"202"}))
                self.assertIsNone(db.execute(
                    "SELECT request_id FROM map_position_mutations WHERE request_id=?",
                    ("blocked-destination-enter",),
                ).fetchone())
                self.assertEqual(
                    service.capacities.verify_integrity(),
                    {"members": 1, "configured_maps": 2},
                )
                self.assertEqual(
                    service.positions.verify_integrity(),
                    {"snapshots": 2, "mutations": 3},
                )
                self.assertFalse(db.in_transaction)

                # After the occupant leaves, a fresh enter succeeds once.
                service.leave(occupant, 202, "free-destination", 1, 8)
                moved = service.enter(
                    owner, 101, "retry-destination-enter", 2, 8, 5, 6
                )
                self.assertFalse(moved.replayed)
                self.assertEqual(
                    moved.snapshot, MapPosition(8, Position(5, 6), 3)
                )
                self.assertEqual(service.capacities.members(7), frozenset())
                self.assertEqual(service.capacities.members(8), frozenset({"101"}))
                self.assertEqual(
                    service.capacities.verify_integrity(),
                    {"members": 1, "configured_maps": 2},
                )
                self.assertEqual(
                    service.positions.verify_integrity(),
                    {"snapshots": 2, "mutations": 5},
                )
                self.assertFalse(db.in_transaction)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
