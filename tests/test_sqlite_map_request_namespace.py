"""Regression coverage for the database-wide map mutation request namespace.

Synthetic persistence contract only; this does not define AOW map or wire rules.
"""
import sqlite3
import unittest

from server.sqlite_map_position_store import (
    MapPositionOperationConflict,
    SqliteMapPositionStore,
)


class MapRequestNamespaceTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.store = SqliteMapPositionStore(self.db)
        self.store.create("hero-a")
        self.store.create("hero-b")

    def test_request_id_cannot_replay_another_characters_receipt(self):
        first = self.store.enter(
            "hero-a", "shared-request", 0, 7, 10, 20
        )

        with self.assertRaises(MapPositionOperationConflict):
            self.store.enter(
                "hero-b", "shared-request", 0, 7, 10, 20
            )

        self.assertFalse(first.replayed)
        self.assertEqual(self.store.get("hero-a"), first.snapshot)
        self.assertEqual(self.store.get("hero-b").revision, 0)
        self.assertIsNone(self.store.get("hero-b").map_id)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE request_id='shared-request'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_request_id_cannot_be_reused_for_another_operation(self):
        first = self.store.enter(
            "hero-a", "shared-operation", 0, 7, 10, 20
        )

        with self.assertRaises(MapPositionOperationConflict):
            self.store.leave(
                "hero-a", "shared-operation", 1, 7
            )

        self.assertFalse(first.replayed)
        self.assertEqual(self.store.get("hero-a"), first.snapshot)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE request_id='shared-operation'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_request_id_cannot_be_reused_from_leave_to_enter(self):
        self.store.enter("hero-a", "enter-first", 0, 7, 10, 20)
        left = self.store.leave("hero-a", "shared-reverse", 1, 7)

        with self.assertRaises(MapPositionOperationConflict):
            self.store.enter(
                "hero-a", "shared-reverse", 2, 7, 30, 40
            )

        self.assertFalse(left.replayed)
        self.assertEqual(self.store.get("hero-a"), left.snapshot)
        self.assertIsNone(self.store.get("hero-a").map_id)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE request_id='shared-reverse'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_request_id_cannot_cross_ordinary_and_validated_move(self):
        self.store.enter("hero-a", "enter-before-move", 0, 7, 10, 20)
        first = self.store.move(
            "hero-a", "shared-move-kind", 1, 7, 11, 20
        )

        with self.assertRaises(MapPositionOperationConflict):
            self.store.move_validated(
                "hero-a", "shared-move-kind", 1, 7, 11, 20,
                max_speed=10, elapsed_seconds=1,
            )

        self.assertFalse(first.replayed)
        self.assertEqual(self.store.get("hero-a"), first.snapshot)
        self.assertEqual(self.store.get("hero-a").position.x, 11)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE request_id='shared-move-kind'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()
