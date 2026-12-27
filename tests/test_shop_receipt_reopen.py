"""Persistence regression for synthetic shop receipts across Domain reopen.

This simulates an application restart by discarding the original Domain
instance and constructing a new one against the same SQLite file. It does
not define AOW packets or original APK behavior.
"""
import tempfile
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopReceiptReopenTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "shop-restart.sqlite3"
        self.domain = Domain(self.database)
        character = self.domain.create_character("test-account", "test-character")
        self.character_id = character["id"]
        self.domain.credit_wallet(self.character_id, 500)
        self.domain.set_shop_item("test.potion", 100)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_receipt_replay_survives_domain_reopen(self):
        original = self.domain.buy_item(
            self.character_id, "test.potion", count=2, request_id="restart-replay-001"
        )

        # Drop the original service object and reopen the same durable database.
        self.domain = None
        reopened = Domain(self.database)
        replay = reopened.buy_item(
            self.character_id, "test.potion", count=2, request_id="restart-replay-001"
        )

        self.assertEqual(replay, original)
        self.assertEqual(reopened.list_inventory(self.character_id), [
            {"item_id": "test.potion", "quantity": 2}
        ])
        with reopened.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
            receipts = db.execute(
                """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                   WHERE character_id=? AND request_id=?""",
                (self.character_id, "restart-replay-001"),
            ).fetchone()[0]
        self.assertEqual(balance, 300)
        self.assertEqual(receipts, 1)


if __name__ == "__main__":
    unittest.main()
