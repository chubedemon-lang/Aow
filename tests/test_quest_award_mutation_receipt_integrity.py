"""Regression tests for quest-award/inventory receipt cross-link integrity."""
import hashlib
import sqlite3
import unittest

from server.sqlite_authorized_quest_inventory_award_service import (
    SqliteAuthorizedQuestInventoryAwardService,
)
from server.sqlite_quest_inventory_award_store import QuestInventoryAwardError


class QuestAwardMutationReceiptIntegrityTests(unittest.TestCase):
    def test_audit_rejects_inventory_mutation_receipt_drift(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.execute(
            "CREATE TABLE characters (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        db.execute("INSERT INTO characters(id, account_id) VALUES (101, 1)")

        service = SqliteAuthorizedQuestInventoryAwardService(
            db, ttl_seconds=30, clock=lambda: 7000.0
        )
        token = service.sessions.issue(1)
        service._inventory.create("101", capacity=4, max_stack=10)
        service.grant_once(token, 101, "integrity-drift-award", 0, 91, "gem", 2)

        mutation_id = "quest-" + hashlib.sha256(
            b"integrity-drift-award"
        ).hexdigest()
        db.execute(
            "UPDATE inventory_mutations SET result_json=? WHERE request_id=?",
            ("{}", mutation_id),
        )

        with self.assertRaisesRegex(
            QuestInventoryAwardError,
            "does not match its inventory mutation",
        ):
            service._awards.verify_integrity()

        self.assertFalse(db.in_transaction)
        self.assertEqual(
            db.execute(
                "SELECT result_json FROM inventory_mutations WHERE request_id=?",
                (mutation_id,),
            ).fetchone()[0],
            "{}",
        )


if __name__ == "__main__":
    unittest.main()
