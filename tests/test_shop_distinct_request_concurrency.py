"""Concurrent distinct purchase requests cannot overspend a synthetic wallet.

This exercises only the local SQLite domain; it does not define AOW packets.
"""
from concurrent.futures import ThreadPoolExecutor
import tempfile
import threading
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopDistinctRequestConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "shop.sqlite3"
        self.domain_a = Domain(self.database)
        character = self.domain_a.create_character("test-account", "test-character")
        self.character_id = character["id"]
        self.domain_a.credit_wallet(self.character_id, 100)
        self.domain_a.set_shop_item("test.potion", 100)
        self.domain_b = Domain(self.database)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_distinct_concurrent_requests_cannot_spend_same_balance(self):
        barrier = threading.Barrier(2)

        def purchase(domain, request_id):
            barrier.wait(timeout=3)
            try:
                result = domain.buy_item(
                    self.character_id,
                    "test.potion",
                    count=1,
                    request_id=request_id,
                )
                return ("success", result)
            except ValueError as exc:
                return ("rejected", str(exc))

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(purchase, self.domain_a, "purchase-a"),
                pool.submit(purchase, self.domain_b, "purchase-b"),
            ]
            outcomes = [future.result(timeout=8) for future in futures]

        successes = [value for status, value in outcomes if status == "success"]
        rejections = [value for status, value in outcomes if status == "rejected"]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(rejections), 1)
        self.assertEqual(rejections[0], "insufficient funds")
        self.assertEqual(successes[0]["balance"], 0)
        self.assertEqual(
            self.domain_a.list_inventory(self.character_id),
            [{"item_id": "test.potion", "quantity": 1}],
        )

        with self.domain_a.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()["balance"]
            receipt_count = db.execute(
                """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                   WHERE character_id=?""",
                (self.character_id,),
            ).fetchone()[0]
        self.assertEqual(balance, 0)
        self.assertEqual(receipt_count, 1)


if __name__ == "__main__":
    unittest.main()
