"""Transactional regressions for the synthetic local shop domain.

These tests cover SQLite rollback and accounting invariants only. They do not
define AOW item IDs, prices, shop messages, or original-client compatibility.
"""

import tempfile
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopPurchaseAtomicityTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "shop.sqlite3"
        self.domain = Domain(self.database)
        self.character = self.domain.create_character("test-account", "test-character")
        self.character_id = self.character["id"]
        self.domain.credit_wallet(self.character_id, 1000)
        self.domain.set_shop_item("test.potion", 100)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_successful_purchase_debits_wallet_and_grants_inventory(self):
        result = self.domain.buy_item(self.character_id, "test.potion", count=2)

        self.assertEqual(result, {
            "item_id": "test.potion",
            "quantity_purchased": 2,
            "total": 200,
            "balance": 800,
        })
        self.assertEqual(
            self.domain.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 2}],
        )

    def test_inventory_overflow_rolls_back_wallet_debit(self):
        maximum = 2_147_483_647
        with self.domain.connection() as db:
            db.execute(
                "INSERT INTO inventory(character_id, item_id, quantity) VALUES (?, ?, ?)",
                (self.character_id, "test.potion", maximum),
            )

        with self.assertRaisesRegex(ValueError, "inventory overflow"):
            self.domain.buy_item(self.character_id, "test.potion", count=1)

        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
            quantity = db.execute(
                "SELECT quantity FROM inventory WHERE character_id=? AND item_id=?",
                (self.character_id, "test.potion"),
            ).fetchone()["quantity"]

        self.assertEqual(balance, 1000)
        self.assertEqual(quantity, maximum)

    def test_insufficient_funds_does_not_create_inventory_row(self):
        with self.assertRaisesRegex(ValueError, "insufficient funds"):
            self.domain.buy_item(self.character_id, "test.potion", count=11)

        self.assertEqual(self.domain.list_inventory(self.character_id), [])
        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
        self.assertEqual(balance, 1000)


if __name__ == "__main__":
    unittest.main()
