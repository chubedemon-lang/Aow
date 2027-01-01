"""Regression coverage for shop savepoint behavior inside caller transactions.

Synthetic SQLite domain test only; no AOW packet or economy assumptions.
"""
import sqlite3
import unittest

from server.sqlite_authorized_shop_service import SqliteAuthorizedShopService
from server.sqlite_inventory_store import SqliteInventoryStore
from server.sqlite_player_state_store import SqlitePlayerStateStore
from server.sqlite_shop_store import ShopOffer, ShopStoreError


class ShopOverflowCallerTransactionTests(unittest.TestCase):
    def test_overflow_rolls_back_only_shop_savepoint(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.execute(
            "CREATE TABLE characters (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        db.execute("INSERT INTO characters(id, account_id) VALUES (101, 1)")
        service = SqliteAuthorizedShopService(
            db,
            {"overflow-pack": ShopOffer("overflow-pack", "overflow-item", 2**31 - 1)},
            max_purchase_quantity=5,
            ttl_seconds=30,
            clock=lambda: 3000.0,
        )
        players = SqlitePlayerStateStore(db)
        inventory = SqliteInventoryStore(db)
        players.create("101", currency=100)
        inventory.create("101", capacity=3, max_stack=10)
        token = service.sessions.issue(1)

        db.execute("CREATE TABLE caller_work (value TEXT NOT NULL)")
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO caller_work(value) VALUES ('keep-me')")

        with self.assertRaisesRegex(ShopStoreError, "total exceeds currency limit"):
            service.purchase(
                token, 101, "outer-overflow", 0, 0, "overflow-pack", 2
            )

        # The shop operation must roll back its savepoint, not the transaction
        # owned by the caller. Earlier caller work remains visible and pending.
        self.assertTrue(db.in_transaction)
        self.assertEqual(
            db.execute("SELECT value FROM caller_work").fetchall(),
            [("keep-me",)],
        )
        self.assertEqual(players.get("101").currency, 100)
        self.assertEqual(players.get("101").revision, 0)
        self.assertEqual(inventory.get("101").items, ())
        self.assertEqual(inventory.get("101").revision, 0)
        self.assertEqual(
            db.execute(
                "SELECT count(*) FROM shop_purchase_receipts WHERE request_id=?",
                ("outer-overflow",),
            ).fetchone()[0],
            0,
        )

        db.commit()
        self.assertFalse(db.in_transaction)
        self.assertEqual(
            db.execute("SELECT value FROM caller_work").fetchall(),
            [("keep-me",)],
        )
        self.assertEqual(service._shop.verify_integrity()["purchases"], 0)


if __name__ == "__main__":
    unittest.main()
