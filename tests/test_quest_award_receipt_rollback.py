"""Fault-injection regressions for atomic synthetic quest inventory awards."""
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


class QuestAwardReceiptRollbackTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "quest-rollback.sqlite3")
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(self.db.close)
        self.db.execute(
            "CREATE TABLE characters (id INTEGER PRIMARY KEY, "
            "account_id INTEGER NOT NULL)"
        )
        self.db.execute(
            "INSERT INTO characters(id, account_id) VALUES (101, 1)"
        )
        self.now = [12000.0]
        self.awards = SqliteAuthorizedQuestInventoryAwardService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        self.inventory = SqliteAuthorizedInventoryService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        self.token = self.awards.sessions.issue(1)
        self.inventory.create(self.token, 101, capacity=4, max_stack=10)

    def _deny_award_receipt_insert(self, action, arg1, arg2, database, trigger):
        if action == sqlite3.SQLITE_INSERT and arg1 == "quest_inventory_awards":
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    def _assert_no_partial_award(self):
        snapshot = self.inventory.get(self.token, 101)
        self.assertEqual(snapshot.items, ())
        self.assertEqual(snapshot.revision, 0)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_mutations"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(self.db.in_transaction)

    def test_receipt_insert_denial_rolls_back_inventory_and_award(self):
        self.db.set_authorizer(self._deny_award_receipt_insert)
        with self.assertRaises(sqlite3.DatabaseError):
            self.awards.grant_once(
                self.token, 101, "rollback-award", 0, 12, "gem", 3
            )
        self.db.set_authorizer(None)
        self._assert_no_partial_award()

    def test_retry_after_receipt_insert_failure_can_commit_once(self):
        self.db.set_authorizer(self._deny_award_receipt_insert)
        with self.assertRaises(sqlite3.DatabaseError):
            self.awards.grant_once(
                self.token, 101, "retry-award", 0, 13, "gem", 2
            )
        self.db.set_authorizer(None)
        self._assert_no_partial_award()

        result = self.awards.grant_once(
            self.token, 101, "retry-award", 0, 13, "gem", 2
        )
        self.assertTrue(result.awarded)
        self.assertFalse(result.replayed)
        self.assertEqual(result.snapshot.count("gem"), 2)
        self.assertEqual(result.snapshot.revision, 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_mutations"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()
