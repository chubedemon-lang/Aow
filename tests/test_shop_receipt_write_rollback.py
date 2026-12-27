"""Rollback regressions when a synthetic purchase receipt cannot be persisted.

These tests exercise only the local SQLite domain. They do not define AOW
wire messages, item identifiers, or original APK behavior.
"""

import tempfile
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopReceiptWriteRollbackTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "receipt-rollback.sqlite3"
        self.domain = Domain(self.database)
        character = self.domain.create_character("receipt-account", "receipt-character")
        self.character_id = character["id"]
        self.domain.credit_wallet(self.character_id, 500)
        self.domain.set_shop_item("test.potion", 100)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_receipt_insert_failure_rolls_back_wallet_and_inventory(self):
        # Simulate a persistence-layer failure after wallet/inventory writes.
        # The trigger aborts the final receipt insert inside the same transaction.
        with self.domain.connection() as db:
            db.execute(
                """
                CREATE TRIGGER reject_mock_purchase_receipt
                BEFORE INSERT ON mock_shop_purchase_receipts
                BEGIN
                    SELECT RAISE(ABORT, 'simulated receipt storage failure');
                END
                """
            )

        with self.assertRaisesRegex(
            Exception, "simulated receipt storage failure"
        ):
            self.domain.buy_item(
                self.character_id,
                "test.potion",
                count=2,
                request_id="receipt-failure-001",
            )

        self.assertEqual(self.domain.list_inventory(self.character_id), [])
        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
            receipt_count = db.execute(
                """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                   WHERE character_id=? AND request_id=?""",
                (self.character_id, "receipt-failure-001"),
            ).fetchone()[0]

        self.assertEqual(balance, 500)
        self.assertEqual(receipt_count, 0)

    def test_purchase_can_succeed_after_receipt_storage_recovers(self):
        with self.domain.connection() as db:
            db.execute(
                """
                CREATE TRIGGER reject_mock_purchase_receipt
                BEFORE INSERT ON mock_shop_purchase_receipts
                BEGIN
                    SELECT RAISE(ABORT, 'simulated receipt storage failure');
                END
                """
            )

        with self.assertRaisesRegex(Exception, "simulated receipt storage failure"):
            self.domain.buy_item(
                self.character_id,
                "test.potion",
                count=1,
                request_id="receipt-retry-001",
            )

        with self.domain.connection() as db:
            db.execute("DROP TRIGGER reject_mock_purchase_receipt")

        result = self.domain.buy_item(
            self.character_id,
            "test.potion",
            count=1,
            request_id="receipt-retry-001",
        )
        self.assertEqual(result["balance"], 400)
        self.assertEqual(
            self.domain.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 1}],
        )


if __name__ == "__main__":
    unittest.main()
