"""Cross-connection idempotency tests for the synthetic SQLite shop only."""
import os
import sqlite3
import tempfile
import threading
import unittest

from server.sqlite_authorized_shop_service import SqliteAuthorizedShopService
from server.sqlite_inventory_store import SqliteInventoryStore
from server.sqlite_player_state_store import SqlitePlayerStateStore
from server.sqlite_shop_store import ShopOffer


class SqliteAuthorizedShopRaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "shop-race.sqlite3")
        self.db1 = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db1.close)
        self.db1.execute(
            """CREATE TABLE characters (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL
            )"""
        )
        self.db1.execute(
            "INSERT INTO characters(id, account_id) VALUES (101, 1)"
        )
        self.offers = {
            "potion-pack": ShopOffer("potion-pack", "potion", 12),
        }
        self.service1 = SqliteAuthorizedShopService(
            self.db1, self.offers, ttl_seconds=300
        )
        self.players = SqlitePlayerStateStore(self.db1)
        self.inventory = SqliteInventoryStore(self.db1)
        self.players.create("101", currency=100)
        self.inventory.create("101", capacity=5, max_stack=10)
        self.token = self.service1.sessions.issue(1)

        self.db2 = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db2.close)
        self.service2 = SqliteAuthorizedShopService(
            self.db2, self.offers, ttl_seconds=300
        )

    def test_same_purchase_racing_across_connections_is_applied_once(self):
        barrier = threading.Barrier(3)
        results = []
        errors = []
        result_lock = threading.Lock()

        def run_purchase(service):
            try:
                barrier.wait(timeout=5)
                result = service.purchase(
                    self.token, 101, "race-buy-1", 0, 0, "potion-pack", 2
                )
                with result_lock:
                    results.append(result)
            except BaseException as exc:
                with result_lock:
                    errors.append(exc)

        threads = [
            threading.Thread(target=run_purchase, args=(self.service1,)),
            threading.Thread(target=run_purchase, args=(self.service2,)),
        ]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=5)
        for thread in threads:
            thread.join(timeout=15)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 2)
        self.assertEqual(sorted(result.replayed for result in results), [False, True])
        self.assertEqual(results[0].player, results[1].player)
        self.assertEqual(results[0].inventory, results[1].inventory)

        self.assertEqual(self.players.get("101").currency, 76)
        self.assertEqual(self.inventory.get("101").count("potion"), 2)
        self.assertEqual(
            self.db1.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            1,
        )
        self.service1._shop.verify_integrity()


if __name__ == "__main__":
    unittest.main()
