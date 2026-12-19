"""Regression tests for durable validated-movement retries.

These tests cover synthetic SQLite behavior only; they do not define AOW
movement physics, coordinate units, packet fields, or client retry behavior.
"""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_map_position_store import SqliteMapPositionStore
from server.synthetic_map_position import MapPosition, Position


class ValidatedMovementReplayTests(unittest.TestCase):
    def test_retry_returns_committed_receipt_without_revalidating_elapsed_time(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "validated-movement.sqlite3")
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            store = SqliteMapPositionStore(db)
            store.create("hero")
            store.enter("hero", "enter", 0, 7, 0, 0)

            original = store.move_validated(
                "hero", "move-once", 1, 7, 3, 4,
                max_speed=5, elapsed_seconds=1.0,
            )
            self.assertFalse(original.replayed)
            self.assertEqual(
                original.snapshot, MapPosition(7, Position(3, 4), 2)
            )
            db.close()

            reopened = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                recovered = SqliteMapPositionStore(reopened)
                # Replaying the same durable request must return its committed
                # result. Re-evaluating this shorter elapsed interval would
                # reject the already-committed 3-4-5 movement.
                replay = recovered.move_validated(
                    "hero", "move-once", 1, 7, 3, 4,
                    max_speed=5, elapsed_seconds=0.5,
                )
                self.assertTrue(replay.replayed)
                self.assertEqual(replay.snapshot, original.snapshot)
                self.assertEqual(recovered.get("hero"), original.snapshot)
                self.assertEqual(
                    recovered.verify_integrity(),
                    {"snapshots": 1, "mutations": 2},
                )
                self.assertFalse(reopened.in_transaction)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
