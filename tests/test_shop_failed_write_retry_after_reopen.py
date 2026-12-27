"""Retry a rolled-back synthetic purchase after reopening the Domain.

This is a local SQLite persistence regression only; it does not define AOW
wire behavior or original APK compatibility.
"""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from server.mock import Domain


class SyntheticShopFailedWriteRetryAfterReopenTests(unittest.TestCase):
    def test_failed_inventory_write_can_retry_same_key_after_domain_reopen(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            database = Path(temp_dir) / "retry-after-reopen.sqlite3"
            domain = Domain(database)
            character = domain.create_character("retry-account", "retry-character")
            character_id = character["id"]
            domain.credit_wallet(character_id, 500)
            domain.set_shop_item("test.potion", 100)

            with domain.connection() as db:
                db.execute(
                    """
                    CREATE TRIGGER reject_mock_inventory_insert
                    BEFORE INSERT ON inventory
                    BEGIN
                        SELECT RAISE(ABORT, 'simulated inventory storage failure');
                    END
                    """
                )

            with self.assertRaisesRegex(
                sqlite3.IntegrityError, "simulated inventory storage failure"
            ):
                domain.buy_item(
                    character_id,
                    "test.potion",
                    count=2,
                    request_id="retry-after-reopen-001",
                )

            with domain.connection() as db:
                self.assertEqual(
                    db.execute(
                        "SELECT balance FROM wallets WHERE character_id=?",
                        (character_id,),
                    ).fetchone()["balance"],
                    500,
                )
                self.assertEqual(
                    db.execute(
                        """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                           WHERE character_id=? AND request_id=?""",
                        (character_id, "retry-after-reopen-001"),
                    ).fetchone()[0],
                    0,
                )
                db.execute("DROP TRIGGER reject_mock_inventory_insert")

            # Domain has no retained connection; constructing a fresh instance
            # proves the retry is not relying on process-local request state.
            reopened = Domain(database)
            result = reopened.buy_item(
                character_id,
                "test.potion",
                count=2,
                request_id="retry-after-reopen-001",
            )

            self.assertEqual(result["balance"], 300)
            self.assertEqual(
                reopened.list_inventory(character_id),
                [{"item_id": "test.potion", "quantity": 2}],
            )
            with reopened.connection() as db:
                self.assertEqual(
                    db.execute(
                        """SELECT COUNT(*) FROM mock_shop_purchase_receipts
                           WHERE character_id=? AND request_id=?""",
                        (character_id, "retry-after-reopen-001"),
                    ).fetchone()[0],
                    1,
                )


if __name__ == "__main__":
    unittest.main()
