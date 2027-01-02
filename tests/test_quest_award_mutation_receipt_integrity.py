"""Regression tests for quest-award/inventory receipt cross-link integrity."""
import hashlib
import sqlite3
import unittest

from server.sqlite_authorized_inventory_service import SqliteAuthorizedInventoryService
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

    def test_audit_ignores_ordinary_inventory_mutations(self):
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
        inventory = SqliteAuthorizedInventoryService(
            db, ttl_seconds=30, clock=lambda: 7000.0
        )
        inventory.apply(token, 101, "ordinary-inventory-update", 0, [("potion", 1)])
        service.grant_once(token, 101, "ordinary-quest-award", 1, 92, "gem", 2)

        report = service._awards.verify_integrity()

        self.assertEqual(
            report,
            {"awards": 1, "linked_inventory_mutations": 1},
        )
        self.assertEqual(
            db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            2,
        )
        self.assertFalse(db.in_transaction)


if __name__ == "__main__":
    unittest.main()
