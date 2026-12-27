"""Idempotency regressions for the synthetic local shop domain.

These tests cover local SQLite request replay only; they do not define AOW
wire messages or original-client compatibility.
"""
import tempfile
import unittest
from pathlib import Path

from server.mock import Domain
from tools.sqlite_domain_audit import inspect_domain_database


class SyntheticShopPurchaseIdempotencyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.domain = Domain(Path(self.temp_dir.name) / "shop.sqlite3")
        character = self.domain.create_character("test-account", "test-character")
        self.character_id = character["id"]
        self.domain.credit_wallet(self.character_id, 500)
        self.domain.set_shop_item("test.potion", 100)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_replaying_same_request_does_not_debit_or_grant_twice(self):
        first = self.domain.buy_item(
            self.character_id, "test.potion", count=2, request_id="purchase-001"
        )
        replay = self.domain.buy_item(
            self.character_id, "test.potion", count=2, request_id="purchase-001"
        )

        self.assertEqual(replay, first)
        self.assertEqual(self.domain.list_inventory(self.character_id), [
            {"item_id": "test.potion", "quantity": 2}
        ])
        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?", (self.character_id,)
            ).fetchone()["balance"]
        self.assertEqual(balance, 300)

    def test_reusing_request_id_with_different_payload_is_rejected(self):
        self.domain.buy_item(
            self.character_id, "test.potion", count=1, request_id="purchase-002"
        )
        with self.assertRaisesRegex(ValueError, "idempotency key conflict"):
            self.domain.buy_item(
                self.character_id, "test.potion", count=2, request_id="purchase-002"
            )

        self.assertEqual(self.domain.list_inventory(self.character_id), [
            {"item_id": "test.potion", "quantity": 1}
        ])
        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?", (self.character_id,)
            ).fetchone()["balance"]
        self.assertEqual(balance, 400)

    def test_invalid_request_id_is_rejected_before_mutation(self):
        with self.assertRaisesRegex(ValueError, "invalid request id"):
            self.domain.buy_item(
                self.character_id, "test.potion", request_id="bad key"
            )
        self.assertEqual(self.domain.list_inventory(self.character_id), [])
        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?", (self.character_id,)
            ).fetchone()["balance"]
        self.assertEqual(balance, 500)


    def test_mock_receipts_do_not_activate_authorized_shop_audit(self):
        with self.domain.connection() as db:
            tables = {
                row["name"]
                for row in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        self.assertIn("mock_shop_purchase_receipts", tables)
        self.assertNotIn("shop_purchase_receipts", tables)
        report = inspect_domain_database(self.domain.database)
        self.assertEqual(report["status"], "no_domain_stores")


    def test_replay_returns_original_receipt_after_catalog_changes(self):
        first = self.domain.buy_item(
            self.character_id, "test.potion", count=1, request_id="purchase-stable"
        )
        self.domain.set_shop_item("test.potion", 250, enabled=False)
        replay = self.domain.buy_item(
            self.character_id, "test.potion", count=1, request_id="purchase-stable"
        )
        self.assertEqual(replay, first)
        self.assertEqual(self.domain.list_inventory(self.character_id), [
            {"item_id": "test.potion", "quantity": 1}
        ])
        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
        self.assertEqual(balance, 400)


if __name__ == "__main__":
    unittest.main()
