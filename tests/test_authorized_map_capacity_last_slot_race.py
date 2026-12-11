"""Concurrent authorized map admission across independent SQLite connections.

Map IDs and capacity are synthetic fixtures, not AOW APK semantics.
"""
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from server.sqlite_authorized_map_service import SqliteAuthorizedMapService
from server.sqlite_map_capacity_store import MapCapacityExceeded
from server.synthetic_map_position import MapPosition, Position


class AuthorizedMapCapacityRaceTests(unittest.TestCase):
    def test_only_one_authorized_character_claims_the_last_slot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "capacity-race.sqlite3")
            now = [1000.0]
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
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
                map_capacities={7: 1},
            )
            tokens = {
                101: service.sessions.issue(1),
                202: service.sessions.issue(2),
            }
            for character_id, token in tokens.items():
                service.create_position(token, character_id)

            barrier = threading.Barrier(2)

            def enter(character_id):
                connection = sqlite3.connect(
                    path, timeout=10, isolation_level=None
                )
                try:
                    local = SqliteAuthorizedMapService(
                        connection, ttl_seconds=30, clock=lambda: now[0]
                    )
                    barrier.wait(timeout=5)
                    try:
                        mutation = local.enter(
                            tokens[character_id], character_id,
                            "last-slot-" + str(character_id),
                            0, 7, character_id, 1,
                        )
                        return character_id, "accepted", mutation.snapshot
                    except MapCapacityExceeded:
                        return character_id, "full", None
                finally:
                    connection.close()

            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    outcomes = list(pool.map(enter, (101, 202)))

                accepted = [item for item in outcomes if item[1] == "accepted"]
                rejected = [item for item in outcomes if item[1] == "full"]
                self.assertEqual(len(accepted), 1)
                self.assertEqual(len(rejected), 1)

                winner = accepted[0][0]
                loser = rejected[0][0]
                self.assertEqual(
                    service.positions.get(str(winner)),
                    MapPosition(7, Position(winner, 1), 1),
                )
                self.assertEqual(
                    service.positions.get(str(loser)),
                    MapPosition(),
                )
                self.assertIsNone(db.execute(
                    "SELECT request_id FROM map_position_mutations WHERE request_id=?",
                    ("last-slot-" + str(loser),),
                ).fetchone())
                self.assertEqual(
                    service.capacities.members(7),
                    frozenset({str(winner)}),
                )
                self.assertEqual(
                    service.capacities.verify_integrity(),
                    {"members": 1, "configured_maps": 1},
                )
                self.assertFalse(db.in_transaction)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
