"""Restart tests for the synthetic durable map-capacity projection.

All map IDs and capacities are local test fixtures, not AOW APK semantics.
"""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_authorized_map_service import SqliteAuthorizedMapService
from server.synthetic_map_position import MapPosition, Position


class AuthorizedMapCapacityRestartTests(unittest.TestCase):
    def test_membership_and_limits_survive_reopen_and_follow_transitions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "capacity-restart.sqlite3")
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
                db,
                ttl_seconds=30,
                clock=lambda: now[0],
                map_capacities={7: 1, 8: 1},
            )
            token = service.sessions.issue(1)
            service.create_position(token, 101)
            entered = service.enter(
                token, 101, "enter-map-7", 0, 7, 10, 20
            )
            self.assertEqual(
                entered.snapshot, MapPosition(7, Position(10, 20), 1)
            )
            self.assertEqual(service.capacities.members(7), frozenset({"101"}))
            self.assertFalse(service.capacities.members(8))
            db.close()

            reopened = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                recovered = SqliteAuthorizedMapService(
                    reopened, ttl_seconds=30, clock=lambda: now[0]
                )
                self.assertEqual(recovered.capacities.capacity(7), 1)
                self.assertEqual(recovered.capacities.capacity(8), 1)
                self.assertEqual(
                    recovered.capacities.members(7), frozenset({"101"})
                )
                self.assertFalse(recovered.capacities.members(8))
                self.assertEqual(
                    recovered.capacities.verify_integrity(),
                    {"members": 1, "configured_maps": 2},
                )

                left = recovered.leave(
                    token, 101, "leave-map-7", 1, 7
                )
                self.assertEqual(left.snapshot, MapPosition(revision=2))
                self.assertFalse(recovered.capacities.members(7))

                joined = recovered.enter(
                    token, 101, "enter-map-8", 2, 8, -3, 4
                )
                self.assertEqual(
                    joined.snapshot, MapPosition(8, Position(-3, 4), 3)
                )
                self.assertFalse(recovered.capacities.members(7))
                self.assertEqual(
                    recovered.capacities.members(8), frozenset({"101"})
                )
                self.assertEqual(
                    recovered.capacities.verify_integrity(),
                    {"members": 1, "configured_maps": 2},
                )
                self.assertFalse(reopened.in_transaction)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
