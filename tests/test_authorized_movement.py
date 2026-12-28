"""Tests for trusted-clock authorized synthetic movement composition."""
import os
import sqlite3
import tempfile
import threading
import unittest

from server.authorized_movement import (
    AuthorizedMovementCoordinator,
    MovementBaselineRequired,
)
from server.monotonic_movement_clock import (
    MonotonicMovementClock,
    MovementClockClosedError,
)
from server.movement_validation import MovementError
from server.sessions import SessionError
from server.sqlite_map_position_store import MapPositionStoreError
from server.sqlite_authorized_map_position_service import (
    SqliteAuthorizedMapPositionService,
)
from server.synthetic_map_position import MapPosition, Position


class AuthorizedMovementCoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        path = os.path.join(self.temp.name, "movement.sqlite3")
        self.db = sqlite3.connect(
            path, timeout=10, isolation_level=None, check_same_thread=False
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
        self.now = [100.0]
        self.service = SqliteAuthorizedMapPositionService(
            self.db, ttl_seconds=300, clock=lambda: 1000.0
        )
        self.owner = self.service.sessions.issue(1)
        self.other = self.service.sessions.issue(2)
        self.service.create_position(self.owner, 101)
        self.service.enter_map(self.owner, 101, "enter", 0, 7, 0, 0)
        self.samples = iter((10.0, 11.0, 12.0, 13.0, 14.0))
        self.movement_clock = MonotonicMovementClock(
            clock=lambda: next(self.samples)
        )
        self.coordinator = AuthorizedMovementCoordinator(
            self.service, clock=self.movement_clock
        )

    def test_prime_then_move_uses_trusted_elapsed_time(self):
        current = self.coordinator.prime(self.owner, 101)
        self.assertEqual(current, MapPosition(7, Position(0, 0), 1))
        result = self.coordinator.move(
            self.owner, 101, "move-1", 1, 7, 3, 4, max_speed=5
        )
        self.assertEqual(result.snapshot, MapPosition(7, Position(3, 4), 2))
        self.assertFalse(result.replayed)

    def test_move_requires_baseline_and_does_not_write_position(self):
        with self.assertRaises(MovementBaselineRequired):
            self.coordinator.move(
                self.owner, 101, "move-no-baseline", 1, 7, 1, 0,
                max_speed=5,
            )
        self.assertEqual(
            self.service.get_position(self.owner, 101),
            MapPosition(7, Position(0, 0), 1),
        )

    def test_unauthorized_attempt_does_not_consume_clock_sample(self):
        self.coordinator.prime(self.owner, 101)
        with self.assertRaises(SessionError):
            self.coordinator.move(
                self.other, 101, "foreign-move", 1, 7, 1, 0,
                max_speed=5,
            )
        result = self.coordinator.move(
            self.owner, 101, "owner-move", 1, 7, 1, 0, max_speed=5
        )
        self.assertEqual(result.snapshot.position, Position(1, 0))

    def test_rejected_move_consumes_elapsed_sample(self):
        self.coordinator.prime(self.owner, 101)
        with self.assertRaises(MovementError):
            self.coordinator.move(
                self.owner, 101, "too-fast", 1, 7, 100, 0,
                max_speed=1,
            )
        # The next interval is one second, not the accumulated two seconds.
        with self.assertRaises(MovementError):
            self.coordinator.move(
                self.owner, 101, "still-too-fast", 1, 7, 3, 0,
                max_speed=1,
            )
        self.assertEqual(
            self.service.get_position(self.owner, 101),
            MapPosition(7, Position(0, 0), 1),
        )

    def test_successful_leave_discards_baseline(self):
        self.coordinator.prime(self.owner, 101)
        self.coordinator.leave_map(
            self.owner, 101, "leave", 1, 7
        )
        self.assertEqual(self.movement_clock.active_count, 0)
        with self.assertRaises(MovementBaselineRequired):
            self.coordinator.move(
                self.owner, 101, "after-leave", 2, 7, 1, 0,
                max_speed=5,
            )

    def test_failed_leave_preserves_baseline(self):
        self.coordinator.prime(self.owner, 101)
        with self.assertRaises(MapPositionStoreError):
            self.coordinator.leave_map(
                self.owner, 101, "wrong-map", 1, 99
            )
        self.assertEqual(self.movement_clock.active_count, 1)

    def test_forget_is_idempotent(self):
        self.coordinator.prime(self.owner, 101)
        self.assertTrue(self.coordinator.forget(self.owner, 101))
        self.assertFalse(self.coordinator.forget(self.owner, 101))
        self.assertEqual(self.movement_clock.active_count, 0)

    def test_stale_session_cleanup_does_not_clear_replacement_baseline(self):
        self.coordinator.prime(self.owner, 101)
        replacement = self.service.sessions.issue(1)
        self.coordinator.prime(replacement, 101)

        self.assertEqual(self.movement_clock.active_count, 2)
        self.assertTrue(self.coordinator.forget(self.owner, 101))
        self.assertEqual(self.movement_clock.active_count, 1)

        result = self.coordinator.move(
            replacement, 101, "replacement-move", 1, 7, 1, 0,
            max_speed=1,
        )
        self.assertEqual(result.snapshot.position, Position(1, 0))

    def test_close_releases_all_baselines_and_is_terminal(self):
        self.coordinator.prime(self.owner, 101)
        replacement = self.service.sessions.issue(1)
        self.coordinator.prime(replacement, 101)
        self.assertEqual(self.movement_clock.active_count, 2)

        self.assertEqual(self.coordinator.close(), 2)
        self.assertEqual(self.movement_clock.active_count, 0)
        self.assertTrue(self.movement_clock.closed)
        self.assertEqual(self.coordinator.close(), 0)

        def unexpected_service_access(*args, **kwargs):
            raise AssertionError("closed coordinator consulted the map service")

        self.service.get_position = unexpected_service_access
        with self.assertRaises(MovementClockClosedError):
            self.coordinator.prime(self.owner, 101)
        with self.assertRaises(MovementClockClosedError):
            self.coordinator.move(
                self.owner, 101, "move-after-close", 1, 7, 1, 0,
                max_speed=5,
            )
        with self.assertRaises(MovementClockClosedError):
            self.coordinator.leave_map(
                self.owner, 101, "leave-after-close", 1, 7
            )
        self.assertEqual(self.movement_clock.active_count, 0)

    def test_leave_after_close_does_not_mutate_durable_map_state(self):
        self.coordinator.prime(self.owner, 101)
        self.coordinator.close()

        with self.assertRaises(MovementClockClosedError):
            self.coordinator.leave_map(
                self.owner, 101, "leave-after-close", 1, 7
            )

        self.assertEqual(
            self.service.get_position(self.owner, 101),
            MapPosition(7, Position(0, 0), 1),
        )
        self.assertEqual(self.movement_clock.active_count, 0)

    def test_close_waits_for_in_flight_leave_before_terminal_shutdown(self):
        self.coordinator.prime(self.owner, 101)
        entered_service = threading.Event()
        release_service = threading.Event()
        close_attempted = threading.Event()
        close_finished = threading.Event()
        errors = []
        original_leave = self.service.leave_map

        def blocked_leave(*args, **kwargs):
            entered_service.set()
            if not release_service.wait(timeout=5):
                raise AssertionError("test did not release leave operation")
            return original_leave(*args, **kwargs)

        self.service.leave_map = blocked_leave

        def leave_worker():
            try:
                self.coordinator.leave_map(
                    self.owner, 101, "concurrent-leave", 1, 7
                )
            except BaseException as exc:
                errors.append(exc)

        def close_worker():
            close_attempted.set()
            try:
                self.coordinator.close()
            except BaseException as exc:
                errors.append(exc)
            finally:
                close_finished.set()

        leave_thread = threading.Thread(target=leave_worker)
        close_thread = threading.Thread(target=close_worker)
        leave_thread.start()
        self.assertTrue(entered_service.wait(timeout=5))
        close_thread.start()
        self.assertTrue(close_attempted.wait(timeout=5))

        try:
            self.assertFalse(close_finished.wait(timeout=0.05))
        finally:
            release_service.set()
            leave_thread.join(timeout=5)
            close_thread.join(timeout=5)

        self.assertFalse(leave_thread.is_alive())
        self.assertFalse(close_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(self.movement_clock.closed)
        self.assertEqual(self.movement_clock.active_count, 0)
        self.assertIsNone(self.service.get_position(self.owner, 101).map_id)


    def test_close_waits_for_in_flight_move_before_terminal_shutdown(self):
        self.coordinator.prime(self.owner, 101)
        entered_service = threading.Event()
        release_service = threading.Event()
        close_attempted = threading.Event()
        close_finished = threading.Event()
        errors = []
        results = []
        original_move = self.service.move_validated

        def blocked_move(*args, **kwargs):
            entered_service.set()
            if not release_service.wait(timeout=5):
                raise AssertionError("test did not release move operation")
            return original_move(*args, **kwargs)

        self.service.move_validated = blocked_move

        def move_worker():
            try:
                results.append(self.coordinator.move(
                    self.owner, 101, "concurrent-move", 1, 7, 1, 0,
                    max_speed=1,
                ))
            except BaseException as exc:
                errors.append(exc)

        def close_worker():
            close_attempted.set()
            try:
                self.coordinator.close()
            except BaseException as exc:
                errors.append(exc)
            finally:
                close_finished.set()

        move_thread = threading.Thread(target=move_worker)
        close_thread = threading.Thread(target=close_worker)
        move_thread.start()
        self.assertTrue(entered_service.wait(timeout=5))
        close_thread.start()
        self.assertTrue(close_attempted.wait(timeout=5))

        try:
            self.assertFalse(close_finished.wait(timeout=0.05))
        finally:
            release_service.set()
            move_thread.join(timeout=5)
            close_thread.join(timeout=5)

        self.assertFalse(move_thread.is_alive())
        self.assertFalse(close_thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].snapshot, MapPosition(7, Position(1, 0), 2))
        self.assertTrue(self.movement_clock.closed)
        self.assertEqual(self.movement_clock.active_count, 0)
        self.assertEqual(
            self.service.get_position(self.owner, 101),
            MapPosition(7, Position(1, 0), 2),
        )


if __name__ == "__main__":
    unittest.main()
