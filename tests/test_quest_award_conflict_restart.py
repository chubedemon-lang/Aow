"""Restart regressions for conflicting synthetic quest award retries."""
import os
import sqlite3
import tempfile
import unittest

from server.sqlite_authorized_inventory_service import (
    SqliteAuthorizedInventoryService,
)
from server.sqlite_authorized_quest_inventory_award_service import (
    SqliteAuthorizedQuestInventoryAwardService,
)
from server.sqlite_quest_inventory_award_store import (
    QuestInventoryAwardConflict,
)


class QuestAwardConflictRestartTests(unittest.TestCase):
    def test_changed_request_payload_and_duplicate_reward_are_rejected_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "quest-conflict.sqlite3")
            now = [15000.0]
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            db.execute(
                "CREATE TABLE characters (id INTEGER PRIMARY KEY, "
                "account_id INTEGER NOT NULL)"
            )
            db.execute(
                "INSERT INTO characters(id, account_id) VALUES (101, 1)"
            )
            awards = SqliteAuthorizedQuestInventoryAwardService(
                db, ttl_seconds=300, clock=lambda: now[0]
            )
            inventory = SqliteAuthorizedInventoryService(
                db, ttl_seconds=300, clock=lambda: now[0]
            )
            token = awards.sessions.issue(1)
            inventory.create(token, 101, capacity=5, max_stack=10)
            original = awards.grant_once(
                token, 101, "quest-award-22", 0, 22, "gem", 2
            )
            self.assertTrue(original.awarded)
            self.assertFalse(original.replayed)
            db.close()

            reopened = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                restored_awards = SqliteAuthorizedQuestInventoryAwardService(
                    reopened, ttl_seconds=300, clock=lambda: now[0]
                )
                restored_inventory = SqliteAuthorizedInventoryService(
                    reopened, ttl_seconds=300, clock=lambda: now[0]
                )

                # Reusing an idempotency key with a changed payload must not
                # replace the durable result or grant another item.
                with self.assertRaises(QuestInventoryAwardConflict):
                    restored_awards.grant_once(
                        token, 101, "quest-award-22", 1, 22, "gold", 1
                    )

                # A different request key cannot claim the same unique
                # character/quest/item reward a second time.
                with self.assertRaises(QuestInventoryAwardConflict):
                    restored_awards.grant_once(
                        token, 101, "quest-award-22-duplicate",
                        1, 22, "gem", 2
                    )

                current = restored_inventory.get(token, 101)
                self.assertEqual(current, original.snapshot)
                self.assertEqual(current.count("gem"), 2)
                self.assertEqual(current.count("gold"), 0)
                self.assertEqual(current.revision, 1)
                self.assertEqual(
                    reopened.execute(
                        "SELECT count(*) FROM quest_inventory_awards"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    reopened.execute(
                        "SELECT count(*) FROM inventory_mutations"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    restored_awards._awards.verify_integrity(),
                    {"awards": 1, "linked_inventory_mutations": 1},
                )
                self.assertFalse(reopened.in_transaction)

                # The audit is read-only and must also work when the caller
                # explicitly marks the reopened connection query-only.
                reopened.execute("PRAGMA query_only=ON")
                self.assertEqual(
                    restored_awards._awards.verify_integrity(),
                    {"awards": 1, "linked_inventory_mutations": 1},
                )
                self.assertFalse(reopened.in_transaction)
                self.assertEqual(
                    reopened.execute(
                        "SELECT count(*) FROM quest_inventory_awards"
                    ).fetchone()[0],
                    1,
                )
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
