"""Concurrent idempotency regressions for the synthetic local shop domain.

These tests use independent SQLite connections and do not define AOW packets
or original-client behavior.
"""
from concurrent.futures import ThreadPoolExecutor
import tempfile
import threading
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopConcurrentIdempotencyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "shop.sqlite3"
        self.domain_a = Domain(self.database)
        character = self.domain_a.create_character("test-account", "test-character")
        self.character_id = character["id"]
        self.domain_a.credit_wallet(self.character_id, 500)
        self.domain_a.set_shop_item("test.potion", 100)
        # A separate Domain instance guarantees a separate connection per call.
        self.domain_b = Domain(self.database)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_concurrent_replay_debits_and_grants_once(self):
        barrier = threading.Barrier(2)

        def purchase(domain):
            barrier.wait(timeout=3)
            return domain.buy_item(
                self.character_id,
                "test.potion",
                count=2,
                request_id="concurrent-purchase-001",
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(purchase, self.domain_a),
                pool.submit(purchase, self.domain_b),
            ]
            results = [future.result(timeout=8) for future in futures]

        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0]["total"], 200)
        self.assertEqual(results[0]["balance"], 300)
        self.assertEqual(
            self.domain_a.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 2}],
        )
        with self.domain_a.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
            receipt_count = db.execute(
                """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                   WHERE character_id=? AND request_id=?""",
                (self.character_id, "concurrent-purchase-001"),
            ).fetchone()[0]
        self.assertEqual(balance, 300)
        self.assertEqual(receipt_count, 1)

    def test_same_request_id_is_scoped_to_character(self):
        other = self.domain_a.create_character("other-account", "other-character")
        self.domain_a.credit_wallet(other["id"], 500)

        first = self.domain_a.buy_item(
            self.character_id, "test.potion", count=1, request_id="shared-key"
        )
        second = self.domain_b.buy_item(
            other["id"], "test.potion", count=1, request_id="shared-key"
        )

        self.assertEqual(first["balance"], 400)
        self.assertEqual(second["balance"], 400)
        self.assertEqual(
            self.domain_a.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 1}],
        )
        self.assertEqual(
            self.domain_b.list_inventory(other["id"]),
            [{"item_id": "test.potion", "quantity": 1}],
        )


if __name__ == "__main__":
    unittest.main()
