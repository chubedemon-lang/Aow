"""Cross-connection idempotency regression tests for synthetic inventory only.

These tests exercise SQLite transaction semantics across independent service
instances. They do not describe AOW item IDs, inventory rules, or wire packets.
"""
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from server.sqlite_authorized_inventory_service import (
    SqliteAuthorizedInventoryService,
)
from server.sqlite_inventory_store import InventoryMutation, InventoryOperationConflict


class AuthorizedInventoryIdempotencyRaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "inventory-race.sqlite3")
        self.db1 = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db1.close)
        self.db1.execute(
            "CREATE TABLE characters (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        self.db1.execute(
            "INSERT INTO characters(id, account_id) VALUES (101, 1)"
        )
        self.service1 = SqliteAuthorizedInventoryService(
            self.db1, ttl_seconds=60, clock=lambda: 10_000.0
        )
        self.token = self.service1.sessions.issue(1)
        self.service1.create(self.token, 101, capacity=4, max_stack=20)

        self.db2 = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db2.close)
        self.service2 = SqliteAuthorizedInventoryService(
            self.db2, ttl_seconds=60, clock=lambda: 10_000.0
        )

    def _race(self, changes_by_service):
        barrier = threading.Barrier(2)

        def apply(service, changes):
            barrier.wait(timeout=5)
            return service.apply(
                self.token, 101, "same-request-id", 0, changes
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(apply, self.service1, changes_by_service[0]),
                pool.submit(apply, self.service2, changes_by_service[1]),
            ]
            results = []
            errors = []
            for future in futures:
                try:
                    results.append(future.result(timeout=10))
                    errors.append(None)
                except Exception as exc:
                    results.append(None)
                    errors.append(exc)
        return results, errors

    def test_identical_concurrent_retry_commits_one_mutation_and_one_receipt(self):
        results, errors = self._race((
            [("potion", 1)],
            [("potion", 1)],
        ))

        self.assertEqual(errors, [None, None])
        self.assertTrue(all(isinstance(item, InventoryMutation) for item in results))
        self.assertEqual(sorted(item.replayed for item in results), [False, True])
        self.assertEqual(results[0].snapshot, results[1].snapshot)

        snapshot = self.service1.get(self.token, 101)
        self.assertEqual(snapshot.count("potion"), 1)
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(
            self.db1.execute(
                "SELECT count(*) FROM inventory_mutations WHERE request_id=?",
                ("same-request-id",),
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db1.in_transaction)
        self.assertFalse(self.db2.in_transaction)

    def test_concurrent_reuse_with_different_payload_has_one_winner(self):
        results, errors = self._race((
            [("potion", 1)],
            [("ore", 1)],
        ))

        successful = [item for item in results if isinstance(item, InventoryMutation)]
        conflicts = [error for error in errors if isinstance(error, InventoryOperationConflict)]
        self.assertEqual(len(successful), 1)
        self.assertEqual(len(conflicts), 1)

        snapshot = self.service1.get(self.token, 101)
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(sum(quantity for _, quantity in snapshot.items), 1)
        self.assertIn(snapshot.items, ((("potion", 1),), (("ore", 1),)))
        self.assertEqual(
            self.db1.execute(
                "SELECT count(*) FROM inventory_mutations WHERE request_id=?",
                ("same-request-id",),
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db1.in_transaction)
        self.assertFalse(self.db2.in_transaction)


if __name__ == "__main__":
    unittest.main()
