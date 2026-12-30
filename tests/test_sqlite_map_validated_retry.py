"""Regression coverage for durable validated-move retry semantics.

These tests cover the synthetic persistence contract only; they do not define
AOW movement rules or wire behavior.
"""
import sqlite3
import unittest

from server.sqlite_map_position_store import SqliteMapPositionStore


class ValidatedMoveRetryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.store = SqliteMapPositionStore(self.db)
        self.store.create("hero")
        self.store.enter("hero", "enter", 0, 7, 10, 20)

    def test_exact_validated_retry_replays_without_rechecking_elapsed_time(self):
        first = self.store.move_validated(
            "hero", "validated-move", 1, 7, 11, 20,
            max_speed=1.0, elapsed_seconds=1.0,
        )
        replay = self.store.move_validated(
            "hero", "validated-move", 1, 7, 11, 20,
            max_speed=1.0, elapsed_seconds=0.0,
        )

        self.assertFalse(first.replayed)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, first.snapshot)
        self.assertEqual(self.store.get("hero"), first.snapshot)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE request_id='validated-move'"
            ).fetchone()[0],
            1,
        )


if __name__ == "__main__":
    unittest.main()
