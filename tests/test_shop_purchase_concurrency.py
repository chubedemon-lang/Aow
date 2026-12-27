"""Concurrent regressions for the synthetic SQLite shop domain.

These tests verify local transaction serialization only. They do not define
AOW shop messages, item identifiers, prices, or original-client behavior.
"""

from concurrent.futures import ThreadPoolExecutor
import tempfile
import threading
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopPurchaseConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database = Path(self.temp_dir.name) / "shop-concurrency.sqlite3"
        self.domain = Domain(self.database)
        character = self.domain.create_character("test-account", "test-character")
        self.character_id = character["id"]
        self.domain.set_shop_item("test.potion", 100)

    def tearDown(self):
        self.temp_dir.cleanup()

    def _race_purchases(self, count=2):
        barrier = threading.Barrier(count)

        def purchase():
            # Each worker owns a separate Domain/SQLite connection.
            worker = Domain(self.database)
            barrier.wait(timeout=5)
            try:
                return ("success", worker.buy_item(self.character_id, "test.potion"))
            except ValueError as exc:
                return ("rejected", str(exc))

        with ThreadPoolExecutor(max_workers=count) as pool:
            return list(pool.map(lambda _: purchase(), range(count)))

    def _snapshot(self):
        with self.domain.connection() as db:
            balance = db.execute(
                "SELECT balance FROM wallets WHERE character_id=?",
                (self.character_id,),
            ).fetchone()
            quantity = db.execute(
                "SELECT quantity FROM inventory WHERE character_id=? AND item_id=?",
                (self.character_id, "test.potion"),
            ).fetchone()
        return (
            None if balance is None else balance["balance"],
            0 if quantity is None else quantity["quantity"],
        )

    def test_concurrent_purchases_do_not_lose_inventory_updates(self):
        self.domain.credit_wallet(self.character_id, 1000)

        results = self._race_purchases()

        self.assertEqual([kind for kind, _ in results], ["success", "success"])
        self.assertEqual(self._snapshot(), (800, 2))

    def test_concurrent_purchases_cannot_overspend_wallet(self):
        self.domain.credit_wallet(self.character_id, 100)

        results = self._race_purchases()

        self.assertEqual(sum(kind == "success" for kind, _ in results), 1)
        rejected = [value for kind, value in results if kind == "rejected"]
        self.assertEqual(rejected, ["insufficient funds"])
        self.assertEqual(self._snapshot(), (0, 1))


if __name__ == "__main__":
    unittest.main()
