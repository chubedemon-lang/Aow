"""Rollback regressions when a synthetic shop inventory write fails.

These tests exercise only the local SQLite domain. They do not define AOW
wire messages, item identifiers, or original APK behavior.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopInventoryWriteRollbackTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "inventory-rollback.sqlite3"
        self.domain = Domain(self.database)
        character = self.domain.create_character("inventory-account", "inventory-character")
        self.character_id = character["id"]
        self.domain.credit_wallet(self.character_id, 500)
        self.domain.set_shop_item("test.potion", 100)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _reject_inventory_writes(self):
        with self.domain.connection() as db:
            db.execute(
                """
                CREATE TRIGGER reject_mock_inventory_insert
                BEFORE INSERT ON inventory
                BEGIN
                    SELECT RAISE(ABORT, 'simulated inventory storage failure');
                END
                """
            )

    def _receipt_count(self, request_id):
        with self.domain.connection() as db:
            return db.execute(
                """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                   WHERE character_id=? AND request_id=?""",
                (self.character_id, request_id),
            ).fetchone()[0]

    def _balance(self):
        with self.domain.connection() as db:
            return db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]

    def test_inventory_insert_failure_rolls_back_wallet_and_receipt(self):
        self._reject_inventory_writes()

        with self.assertRaisesRegex(
            sqlite3.IntegrityError, "simulated inventory storage failure"
        ):
            self.domain.buy_item(
                self.character_id,
                "test.potion",
                count=2,
                request_id="inventory-failure-001",
            )

        self.assertEqual(self._balance(), 500)
        self.assertEqual(self.domain.list_inventory(self.character_id), [])
        self.assertEqual(self._receipt_count("inventory-failure-001"), 0)

    def test_purchase_succeeds_after_inventory_storage_recovers(self):
        self._reject_inventory_writes()

        with self.assertRaisesRegex(
            sqlite3.IntegrityError, "simulated inventory storage failure"
        ):
            self.domain.buy_item(
                self.character_id,
                "test.potion",
                count=1,
                request_id="inventory-retry-001",
            )

        with self.domain.connection() as db:
            db.execute("DROP TRIGGER reject_mock_inventory_insert")

        result = self.domain.buy_item(
            self.character_id,
            "test.potion",
            count=1,
            request_id="inventory-retry-001",
        )

        self.assertEqual(result["balance"], 400)
        self.assertEqual(self._balance(), 400)
        self.assertEqual(
            self.domain.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 1}],
        )
        self.assertEqual(self._receipt_count("inventory-retry-001"), 1)


if __name__ == "__main__":
    unittest.main()
