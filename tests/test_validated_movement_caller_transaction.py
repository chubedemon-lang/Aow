"""Regression tests for validated movement inside caller-owned transactions.

These tests cover synthetic SQLite savepoint behavior only; they do not define
AOW movement rules or client protocol semantics.
"""
import sqlite3
import unittest

from server.movement_validation import MovementError
from server.sqlite_map_position_store import SqliteMapPositionStore
from server.synthetic_map_position import MapPosition, Position


class ValidatedMovementCallerTransactionTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.store = SqliteMapPositionStore(self.db)
        self.store.create("hero")
        self.store.enter("hero", "enter", 0, 7, 0, 0)
        self.db.execute("CREATE TABLE caller_work (value INTEGER)")

    def test_rejected_validated_move_rolls_back_savepoint_only(self):
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO caller_work VALUES (1)")

        with self.assertRaises(MovementError):
            self.store.move_validated(
                "hero", "too-fast", 1, 7, 3, 4,
                max_speed=1, elapsed_seconds=0.1,
            )

        self.assertTrue(self.db.in_transaction)
        self.assertEqual(self.store.get("hero"), MapPosition(7, Position(0, 0), 1))
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations WHERE request_id='too-fast'"
            ).fetchone()[0],
            0,
        )

        self.db.execute("INSERT INTO caller_work VALUES (2)")
        self.db.commit()
        self.assertEqual(
            self.db.execute("SELECT value FROM caller_work ORDER BY value").fetchall(),
            [(1,), (2,)],
        )
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.store.verify_integrity(),
            {"snapshots": 1, "mutations": 1},
        )

    def test_caller_rollback_reverts_successful_validated_move_and_receipt(self):
        self.db.execute("BEGIN")
        self.db.execute("INSERT INTO caller_work VALUES (3)")
        result = self.store.move_validated(
            "hero", "move-in-caller", 1, 7, 3, 4,
            max_speed=5, elapsed_seconds=1,
        )
        self.assertFalse(result.replayed)
        self.assertEqual(result.snapshot, MapPosition(7, Position(3, 4), 2))
        self.assertTrue(self.db.in_transaction)

        self.db.rollback()
        self.assertEqual(self.store.get("hero"), MapPosition(7, Position(0, 0), 1))
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations WHERE request_id='move-in-caller'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM caller_work").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.store.verify_integrity(),
            {"snapshots": 1, "mutations": 1},
        )


if __name__ == "__main__":
    unittest.main()
