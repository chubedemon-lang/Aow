"""Regression tests for atomic rollback of rejected synthetic shop purchases."""
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_shop_service import SqliteAuthorizedShopService
from server.sqlite_inventory_store import SqliteInventoryStore
from server.sqlite_player_state_store import SqlitePlayerStateStore
from server.sqlite_shop_store import ShopInsufficientFunds, ShopOffer


class ShopInsufficientFundsRollbackTests(unittest.TestCase):
    def test_insufficient_funds_changes_neither_wallet_inventory_nor_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "shop.sqlite3")
            db = sqlite3.connect(
                path, timeout=10, isolation_level=None,
                check_same_thread=False,
            )
            try:
                db.execute(
                    """CREATE TABLE characters (
                        id INTEGER PRIMARY KEY,
                        account_id INTEGER NOT NULL
                    )"""
                )
                db.execute(
                    "INSERT INTO characters(id, account_id) VALUES (101, 1)"
                )
                players = SqlitePlayerStateStore(db)
                inventory = SqliteInventoryStore(db)
                players.create("101", level=1, experience=0, currency=50)
                inventory.create("101", capacity=3, max_stack=10)
                service = SqliteAuthorizedShopService(
                    db,
                    {"potion-pack": ShopOffer("potion-pack", "potion", 12)},
                    max_purchase_quantity=5,
                    ttl_seconds=30,
                    clock=lambda: 3000.0,
                )
                token = service.sessions.issue(1)

                with self.assertRaises(ShopInsufficientFunds):
                    service.purchase(
                        token, 101, "insufficient-buy", 0, 0,
                        "potion-pack", 5,
                    )

                self.assertEqual(players.get("101").currency, 50)
                self.assertEqual(players.get("101").revision, 0)
                self.assertEqual(inventory.get("101").items, ())
                self.assertEqual(inventory.get("101").revision, 0)
                self.assertEqual(
                    db.execute(
                        "SELECT count(*) FROM shop_purchase_receipts"
                    ).fetchone()[0],
                    0,
                )
                self.assertEqual(service._shop.verify_integrity()["purchases"], 0)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
