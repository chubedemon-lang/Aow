"""Atomic cross-map capacity transfer regression for the synthetic server.

Map IDs, coordinates and capacity are local test fixtures, not AOW semantics.
"""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_authorized_map_service import SqliteAuthorizedMapService
from server.sqlite_map_capacity_store import MapCapacityExceeded
from server.synthetic_map_position import MapPosition, Position


class MapTransferCapacityRollbackTests(unittest.TestCase):
    def test_full_destination_rejection_preserves_source_until_slot_is_freed(self):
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

                # The target is full. The entire authorized move must roll back:
                # source snapshot, source membership and receipts stay unchanged.
                with self.assertRaises(MapCapacityExceeded):
                    service.move(owner, 101, "blocked-transfer", 1, 7, 5, 6)

                self.assertEqual(
                    service.get_position(owner, 101),
                    MapPosition(7, Position(1, 2), 1),
                )
                self.assertEqual(service.capacities.members(7), frozenset({"101"}))
                self.assertEqual(service.capacities.members(8), frozenset({"202"}))
                self.assertIsNone(db.execute(
                    "SELECT request_id FROM map_position_mutations WHERE request_id=?",
                    ("blocked-transfer",),
                ).fetchone())
                self.assertEqual(
                    service.capacities.verify_integrity(),
                    {"members": 2, "configured_maps": 2},
                )
                self.assertEqual(
                    service.positions.verify_integrity(),
                    {"snapshots": 2, "mutations": 2},
                )
                self.assertFalse(db.in_transaction)

                # Once the destination slot is freed, a fresh request succeeds
                # and transfers the membership exactly once.
                service.leave(occupant, 202, "free-destination", 1, 8)
                moved = service.move(owner, 101, "retry-transfer", 1, 7, 5, 6)
                self.assertFalse(moved.replayed)
                self.assertEqual(moved.snapshot, MapPosition(8, Position(5, 6), 2))
                self.assertEqual(service.capacities.members(7), frozenset())
                self.assertEqual(service.capacities.members(8), frozenset({"101"}))
                self.assertEqual(
                    service.capacities.verify_integrity(),
                    {"members": 1, "configured_maps": 2},
                )
                self.assertEqual(
                    service.positions.verify_integrity(),
                    {"snapshots": 2, "mutations": 4},
                )
                self.assertFalse(db.in_transaction)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
