"""Restart regressions for synthetic purchase receipt replay semantics.

These tests exercise only the local SQLite domain. They do not describe AOW
wire packets, shop identifiers, or original APK behavior.
"""
import tempfile
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopReceiptReopenCatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "shop-reopen-catalog.sqlite3"
        self.domain = Domain(self.database)
        character = self.domain.create_character("restart-account", "restart-character")
        self.character_id = character["id"]
        self.domain.credit_wallet(self.character_id, 500)
        self.domain.set_shop_item("test.potion", 100)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _purchase_then_reopen(self):
        original = self.domain.buy_item(
            self.character_id,
            "test.potion",
            count=2,
            request_id="restart-catalog-001",
        )
        self.domain = None
        return original, Domain(self.database)

    def test_receipt_replay_survives_catalog_disable_after_reopen(self):
        original, reopened = self._purchase_then_reopen()
        reopened.set_shop_item("test.potion", 100, enabled=False)

        replay = reopened.buy_item(
            self.character_id,
            "test.potion",
            count=2,
            request_id="restart-catalog-001",
        )

        self.assertEqual(replay, original)
        self.assertEqual(
            reopened.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 2}],
        )
        with reopened.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
            receipt_count = db.execute(
                """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                   WHERE character_id=? AND request_id=?""",
                (self.character_id, "restart-catalog-001"),
            ).fetchone()[0]
        self.assertEqual(balance, 300)
        self.assertEqual(receipt_count, 1)

    def test_reopened_receipt_rejects_reused_key_with_different_quantity(self):
        _, reopened = self._purchase_then_reopen()

        with self.assertRaisesRegex(ValueError, "idempotency key conflict"):
            reopened.buy_item(
                self.character_id,
                "test.potion",
                count=3,
                request_id="restart-catalog-001",
            )

        self.assertEqual(
            reopened.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 2}],
        )
        with reopened.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
        self.assertEqual(balance, 300)


if __name__ == "__main__":
    unittest.main()
