"""Session ownership gate tests use only synthetic local SQLite records."""
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from server.sessions import SessionError
from server.sqlite_authorized_map_service import (
    AuthorizedMapOccupancySnapshot,
    SqliteAuthorizedMapService,
)
from server.sqlite_map_position_store import (
    MapPositionAlreadyExists,
    MapPositionOperationConflict,
)
from server.sqlite_map_capacity_store import (
    MapCapacityExceeded,
    MapCapacityStoreError,
)
from server.synthetic_map_position import MapPosition, Position
from server.sqlite_session_store import SqliteSessionStore


class SqliteAuthorizedMapServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "authorized-map.sqlite3")
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db.close)
        self.db.execute(
            """CREATE TABLE characters (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL
            )"""
        )
        self.db.executemany(
            "INSERT INTO characters(id, account_id) VALUES (?, ?)",
            ((101, 1), (202, 2)),
        )
        self.db.commit()
        self.now = [1000.0]
        self.service = SqliteAuthorizedMapService(
            self.db, ttl_seconds=30, clock=lambda: self.now[0]
        )
        self.owner_token = self.service.sessions.issue(1)
        self.other_token = self.service.sessions.issue(2)

    def test_owner_can_create_enter_move_leave_and_read(self):
        self.assertEqual(
            self.service.create_position(self.owner_token, 101),
            MapPosition(),
        )
        entered = self.service.enter(
            self.owner_token, 101, "enter-1", 0, 7, 10, -4
        )
        self.assertEqual(entered.snapshot,
                         MapPosition(7, Position(10, -4), 1))
        moved = self.service.move(
            self.owner_token, 101, "move-1", 1, 7, 12, -3
        )
        self.assertEqual(moved.snapshot,
                         MapPosition(7, Position(12, -3), 2))
        left = self.service.leave(
            self.owner_token, 101, "leave-1", 2, 7
        )
        self.assertEqual(left.snapshot, MapPosition(revision=3))
        self.assertEqual(
            self.service.get_position(self.owner_token, 101),
            left.snapshot,
        )

    def test_authorized_validated_move_enforces_server_supplied_speed_policy(self):
        self.service.create_position(self.owner_token, 101)
        self.service.enter(
            self.owner_token, 101, "validated-enter", 0, 7, 0, 0
        )

        with self.assertRaises(ValueError):
            self.service.move_validated(
                self.owner_token, 101, "too-fast", 1, 7, 100, 0,
                max_speed=5, elapsed_seconds=1.0,
            )

        self.assertEqual(
            self.service.get_position(self.owner_token, 101),
            MapPosition(7, Position(0, 0), 1),
        )
        self.assertIsNone(self.db.execute(
            "SELECT request_id FROM map_position_mutations WHERE request_id=?",
            ("too-fast",),
        ).fetchone())

        moved = self.service.move_validated(
            self.owner_token, 101, "within-speed", 1, 7, 3, 4,
            max_speed=5, elapsed_seconds=1.0,
        )
        self.assertEqual(moved.snapshot, MapPosition(7, Position(3, 4), 2))

        with self.assertRaises(SessionError):
            self.service.move_validated(
                self.other_token, 101, "foreign-validated", 2, 7, 4, 4,
                max_speed=5, elapsed_seconds=1.0,
            )
        self.assertFalse(self.db.in_transaction)
    def test_other_account_cannot_read_or_mutate_owned_character(self):
        self.service.create_position(self.owner_token, 101)
        self.service.enter(self.owner_token, 101, "owner-enter", 0, 1, 0, 0)
        attempts = (
            lambda: self.service.get_position(self.other_token, 101),
            lambda: self.service.create_position(self.other_token, 101),
            lambda: self.service.enter(
                self.other_token, 101, "foreign-enter", 1, 1, 1, 1
            ),
            lambda: self.service.move(
                self.other_token, 101, "foreign-move", 1, 1, 1, 1
            ),
            lambda: self.service.leave(
                self.other_token, 101, "foreign-leave", 1, 1
            ),
        )
        for attempt in attempts:
            with self.subTest(attempt=attempt), self.assertRaises(SessionError):
                attempt()
        self.assertEqual(
            self.service.get_position(self.owner_token, 101),
            MapPosition(1, Position(0, 0), 1),
        )

    def test_unknown_and_foreign_character_have_same_authorization_error(self):
        messages = []
        for character_id in (202, 999):
            with self.assertRaises(SessionError) as caught:
                self.service.get_position(self.owner_token, character_id)
            messages.append(str(caught.exception))
        self.assertEqual(messages[0], messages[1])

    def test_expired_session_cannot_read_or_mutate(self):
        self.service.create_position(self.owner_token, 101)
        self.now[0] = 1030.0
        with self.assertRaises(SessionError):
            self.service.get_position(self.owner_token, 101)
        with self.assertRaises(SessionError):
            self.service.enter(self.owner_token, 101, "expired", 0, 1, 0, 0)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations"
            ).fetchone()[0],
            0,
        )

    def test_revoked_session_cannot_read_or_mutate(self):
        self.service.create_position(self.owner_token, 101)
        self.assertTrue(self.service.sessions.revoke(self.owner_token))
        self.assertFalse(self.service.sessions.revoke(self.owner_token))
        with self.assertRaises(SessionError):
            self.service.get_position(self.owner_token, 101)
        with self.assertRaises(SessionError):
            self.service.move(self.owner_token, 101, "revoked", 0, 1, 1, 1)

    def test_invalid_character_ids_fail_closed(self):
        for value in (True, 0, -1, "101", None):
            with self.subTest(value=value), self.assertRaises(SessionError):
                self.service.create_position(self.owner_token, value)

    def test_idempotent_retry_is_authorized_each_time(self):
        self.service.create_position(self.owner_token, 101)
        first = self.service.enter(
            self.owner_token, 101, "retry", 0, 3, 4, 5
        )
        self.service.move(
            self.owner_token, 101, "next", 1, 3, 6, 7
        )
        replay = self.service.enter(
            self.owner_token, 101, "retry", 0, 3, 4, 5
        )
        self.assertFalse(first.replayed)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, first.snapshot)
        with self.assertRaises(SessionError):
            self.service.enter(
                self.other_token, 101, "retry", 0, 3, 4, 5
            )

    def test_duplicate_position_creation_is_not_silently_accepted(self):
        self.service.create_position(self.owner_token, 101)
        with self.assertRaises(MapPositionAlreadyExists):
            self.service.create_position(self.owner_token, 101)

    def test_service_requires_existing_ownership_schema_without_side_effects(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        with self.assertRaisesRegex(ValueError, "characters"):
            SqliteAuthorizedMapService(db)
        self.assertEqual(
            db.execute(
                "SELECT count(*) FROM sqlite_master WHERE name='durable_sessions'"
            ).fetchone()[0],
            0,
        )



    def test_session_revocation_serializes_with_map_movement(self):
        self.service.create_position(self.owner_token, 101)
        self.service.enter(self.owner_token, 101, "before-move", 0, 1, 0, 0)
        entered = threading.Event()
        release = threading.Event()
        revoke_started = threading.Event()
        revoke_done = threading.Event()
        outcome = {}
        original_move = self.service.positions.move

        def paused_move(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test did not release map movement")
            return original_move(*args, **kwargs)

        self.service.positions.move = paused_move

        def move():
            try:
                outcome["mutation"] = self.service.move(
                    self.owner_token, 101, "atomic-revoke-move",
                    1, 1, 2, 3,
                )
            except BaseException as exc:
                outcome["mutation_error"] = exc

        def revoke():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                sessions = SqliteSessionStore(
                    connection, ttl_seconds=30, clock=lambda: self.now[0]
                )
                revoke_started.set()
                outcome["revoked"] = sessions.revoke(self.owner_token)
            except BaseException as exc:
                outcome["revoke_error"] = exc
            finally:
                connection.close()
                revoke_done.set()

        mutation_thread = threading.Thread(target=move)
        revoke_thread = threading.Thread(target=revoke)
        mutation_thread.start()
        self.assertTrue(entered.wait(5))
        revoke_thread.start()
        self.assertTrue(revoke_started.wait(5))
        try:
            self.assertFalse(revoke_done.wait(0.2))
        finally:
            release.set()
        mutation_thread.join(5)
        revoke_thread.join(5)
        self.assertFalse(mutation_thread.is_alive())
        self.assertFalse(revoke_thread.is_alive())
        self.assertNotIn("mutation_error", outcome)
        self.assertNotIn("revoke_error", outcome)
        self.assertTrue(outcome["revoked"])
        self.assertEqual(outcome["mutation"].snapshot, MapPosition(1, Position(2, 3), 2))
        self.assertEqual(self.service.positions.get("101"), MapPosition(1, Position(2, 3), 2))
        with self.assertRaises(SessionError):
            self.service.get_position(self.owner_token, 101)


    def test_capacity_rejection_rolls_back_position_and_receipt_atomically(self):
        self.service.configure_map_capacity(7, 1)
        self.service.create_position(self.owner_token, 101)
        self.service.create_position(self.other_token, 202)

        accepted = self.service.enter(
            self.owner_token, 101, "capacity-first-enter", 0, 7, 1, 2
        )
        self.assertEqual(accepted.snapshot, MapPosition(7, Position(1, 2), 1))

        with self.assertRaises(MapCapacityExceeded):
            self.service.enter(
                self.other_token, 202, "capacity-rejected-enter", 0, 7, 3, 4
            )

        # A rejected admission must leave position, receipt, and occupancy
        # at the exact pre-request state.
        self.assertEqual(
            self.service.get_position(self.other_token, 202),
            MapPosition(),
        )
        self.assertIsNone(self.db.execute(
            "SELECT request_id FROM map_position_mutations WHERE request_id=?",
            ("capacity-rejected-enter",),
        ).fetchone())
        self.assertEqual(
            self.service.capacities.members(7),
            frozenset({"101"}),
        )
        self.assertEqual(
            self.service.capacities.verify_integrity(),
            {"members": 1, "configured_maps": 1},
        )


    def test_startup_capacity_configuration_rolls_back_as_a_batch(self):
        # Constructor configuration is one caller-owned transaction: if a
        # later map entry is invalid, earlier entries must not persist.
        with self.assertRaisesRegex(ValueError, "invalid map capacity"):
            SqliteAuthorizedMapService(
                self.db,
                ttl_seconds=30,
                clock=lambda: self.now[0],
                map_capacities={7: 2, 8: 0},
            )

        self.assertFalse(self.db.in_transaction)
        self.assertIsNone(self.db.execute(
            "SELECT capacity FROM map_capacity_limits WHERE map_id=7"
        ).fetchone())
        self.assertIsNone(self.db.execute(
            "SELECT capacity FROM map_capacity_limits WHERE map_id=8"
        ).fetchone())
        self.assertEqual(self.service.capacities.members(7), frozenset())
        self.assertEqual(self.service.capacities.members(8), frozenset())



    def test_boolean_map_ids_and_coordinates_fail_without_receipts(self):
        self.service.create_position(self.owner_token, 101)

        invalid_enters = (
            ("bool-map-id", True, 1, 2),
            ("bool-x", 1, True, 2),
            ("bool-y", 1, 2, True),
        )
        for request_id, map_id, x, y in invalid_enters:
            with self.subTest(request_id=request_id), self.assertRaises(ValueError):
                self.service.enter(
                    self.owner_token, 101, request_id, 0, map_id, x, y
                )

        self.assertEqual(self.service.get_position(self.owner_token, 101), MapPosition())
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM map_position_mutations").fetchone()[0],
            0,
        )

        self.service.enter(self.owner_token, 101, "valid-enter", 0, 7, 10, 20)
        invalid_moves = (
            ("bool-move-map", True, 11, 21),
            ("bool-move-x", 7, True, 21),
            ("bool-move-y", 7, 11, True),
        )
        for request_id, map_id, x, y in invalid_moves:
            with self.subTest(request_id=request_id), self.assertRaises(ValueError):
                self.service.move(
                    self.owner_token, 101, request_id, 1, map_id, x, y
                )

        self.assertEqual(
            self.service.get_position(self.owner_token, 101),
            MapPosition(7, Position(10, 20), 1),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations"
            ).fetchone()[0],
            1,
        )



    def test_capacity_admission_is_atomic_across_authorized_service_connections(self):
        self.service.configure_map_capacity(19, 1)
        self.service.create_position(self.owner_token, 101)
        self.service.create_position(self.other_token, 202)

        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(second_db.close)
        second_service = SqliteAuthorizedMapService(
            second_db, ttl_seconds=30, clock=lambda: self.now[0]
        )
        second_token = second_service.sessions.issue(2)
        barrier = threading.Barrier(2)

        def enter(service, token, character_id, request_id, x):
            barrier.wait(timeout=5)
            try:
                service.enter(token, character_id, request_id, 0, 19, x, 0)
                return "accepted"
            except MapCapacityExceeded:
                return "full"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(
                lambda args: enter(*args),
                (
                    (self.service, self.owner_token, 101, "capacity-race-a", 1),
                    (second_service, second_token, 202, "capacity-race-b", 2),
                ),
            ))

        self.assertCountEqual(outcomes, ("accepted", "full"))
        members = self.service.capacities.members(19)
        self.assertEqual(len(members), 1)
        winner = next(iter(members))
        loser = "101" if winner == "202" else "202"
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE request_id IN (?, ?)",
                ("capacity-race-a", "capacity-race-b"),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT map_id FROM map_position_snapshots WHERE character_id=?",
                (loser,),
            ).fetchone(),
            (None,),
        )
        self.assertEqual(
            self.service.capacities.verify_integrity(),
            {"members": 1, "configured_maps": 1},
        )


    def test_owner_reads_occupancy_without_exposing_member_identifiers(self):
        self.service.configure_map_capacity(7, 2)
        self.service.create_position(self.owner_token, 101)
        self.service.create_position(self.other_token, 202)
        self.service.enter(self.owner_token, 101, "occupancy-a", 0, 7, 1, 2)
        self.service.enter(self.other_token, 202, "occupancy-b", 0, 7, 3, 4)

        result = self.service.get_occupancy_snapshot(
            self.owner_token, 101, 7
        )
        self.assertEqual(
            result, AuthorizedMapOccupancySnapshot(7, 2, 2)
        )
        self.assertFalse(hasattr(result, "members"))
        self.assertFalse(self.db.in_transaction)

    def test_occupancy_snapshot_rejects_foreign_or_wrong_map_queries(self):
        self.service.configure_map_capacity(7, 2)
        self.service.create_position(self.owner_token, 101)
        self.service.enter(self.owner_token, 101, "occupancy-owner", 0, 7, 1, 2)

        with self.assertRaises(SessionError):
            self.service.get_occupancy_snapshot(self.other_token, 101, 7)
        with self.assertRaisesRegex(
            MapCapacityStoreError, "not currently in the requested map"
        ):
            self.service.get_occupancy_snapshot(self.owner_token, 101, 8)
        self.assertFalse(self.db.in_transaction)

    def test_occupancy_snapshot_returns_none_for_unconfigured_current_map(self):
        self.service.create_position(self.owner_token, 101)
        self.service.enter(self.owner_token, 101, "occupancy-unconfigured", 0, 9, 1, 2)
        self.assertIsNone(
            self.service.get_occupancy_snapshot(self.owner_token, 101, 9)
        )
        self.assertFalse(self.db.in_transaction)

    def test_occupancy_snapshot_rejects_invalid_map_ids_before_database_work(self):
        self.service.create_position(self.owner_token, 101)
        for map_id in (True, -1, 2**31, "7", None):
            with self.subTest(map_id=map_id), self.assertRaisesRegex(
                ValueError, "map id"
            ):
                self.service.get_occupancy_snapshot(
                    self.owner_token, 101, map_id
                )
        self.assertFalse(self.db.in_transaction)


    def test_validated_move_retry_replays_original_receipt_without_mutating_current_position(self):
        self.service.create_position(self.owner_token, 101)
        self.service.enter(
            self.owner_token, 101, "validated-retry-enter", 0, 7, 0, 0
        )
        first = self.service.move_validated(
            self.owner_token, 101, "validated-retry", 1, 7, 3, 4,
            max_speed=5, elapsed_seconds=1.0,
        )
        later = self.service.move(
            self.owner_token, 101, "validated-later", 2, 7, 8, 9
        )

        replay = self.service.move_validated(
            self.owner_token, 101, "validated-retry", 1, 7, 3, 4,
            max_speed=5, elapsed_seconds=1.0,
        )
        self.assertFalse(first.replayed)
        self.assertFalse(later.replayed)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, first.snapshot)
        self.assertEqual(
            self.service.get_position(self.owner_token, 101),
            later.snapshot,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE request_id='validated-retry'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)

        with self.assertRaises(MapPositionOperationConflict):
            self.service.move_validated(
                self.owner_token, 101, "validated-retry", 1, 7, 4, 4,
                max_speed=5, elapsed_seconds=1.0,
            )
        self.assertEqual(
            self.service.get_position(self.owner_token, 101),
            later.snapshot,
        )
        self.assertFalse(self.db.in_transaction)

    def test_rejected_validated_move_does_not_consume_request_id(self):
        self.service.create_position(self.owner_token, 101)
        self.service.enter(
            self.owner_token, 101, "validated-reuse-enter", 0, 7, 0, 0
        )
        with self.assertRaises(ValueError):
            self.service.move_validated(
                self.owner_token, 101, "validated-reuse", 1, 7, 100, 0,
                max_speed=5, elapsed_seconds=1.0,
            )

        self.assertFalse(self.db.in_transaction)
        accepted = self.service.move_validated(
            self.owner_token, 101, "validated-reuse", 1, 7, 3, 4,
            max_speed=5, elapsed_seconds=1.0,
        )
        self.assertFalse(accepted.replayed)
        self.assertEqual(
            accepted.snapshot, MapPosition(7, Position(3, 4), 2)
        )
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()
