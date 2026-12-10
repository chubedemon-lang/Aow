"""Cross-character idempotency isolation for durable synthetic inventories."""

import os
import sqlite3
import tempfile
import unittest

from server.sqlite_inventory_store import (
    InventoryOperationConflict,
    SqliteInventoryStore,
)


class InventoryCharacterRequestIdIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "inventory.sqlite3")
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(self.db.close)
        self.store = SqliteInventoryStore(self.db)
        self.store.create("character-a", capacity=5, max_stack=20)
        self.store.create("character-b", capacity=5, max_stack=20)

    def test_request_id_cannot_replay_across_characters(self):
        first = self.store.apply(
            "character-a", "shared-request", 0, [("potion", 2)]
        )
        self.assertFalse(first.replayed)

        with self.assertRaises(InventoryOperationConflict):
            self.store.apply(
                "character-b", "shared-request", 0, [("potion", 2)]
            )

        self.assertEqual(
            self.store.get("character-a").items, (("potion", 2),)
        )
        self.assertEqual(self.store.get("character-a").revision, 1)
        self.assertEqual(self.store.get("character-b").items, ())
        self.assertEqual(self.store.get("character-b").revision, 0)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_mutations"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.store.verify_integrity(),
            {
                "snapshots": 2,
                "items": 1,
                "mutations": 1,
                "anchored_snapshots": 2,
                "legacy_unanchored_snapshots": 0,
            },
        )
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()
