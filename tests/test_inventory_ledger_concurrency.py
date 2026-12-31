"""Concurrency regressions for the synthetic in-memory inventory ledger."""
import threading
import unittest

from server.inventory_ledger import InventoryError, InventoryLedger, ItemDefinition


class InventoryLedgerConcurrencyTests(unittest.TestCase):
    def test_two_consumers_cannot_both_spend_the_last_item(self):
        ledger = InventoryLedger(
            {"token": ItemDefinition("token", 10)}, slot_limit=2
        )
        ledger.grant("alice", "token", 1)
        barrier = threading.Barrier(3)
        outcomes = []
        outcomes_lock = threading.Lock()

        def consume():
            barrier.wait()
            try:
                ledger.consume_many("alice", {"token": 1})
                result = "consumed"
            except InventoryError:
                result = "rejected"
            with outcomes_lock:
                outcomes.append(result)

        threads = [threading.Thread(target=consume) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive(), "consumer thread did not finish")

        self.assertCountEqual(outcomes, ["consumed", "rejected"])
        self.assertEqual(ledger.snapshot("alice"), {})

    def test_concurrent_grants_preserve_stack_limit(self):
        ledger = InventoryLedger(
            {"token": ItemDefinition("token", 10)}, slot_limit=2
        )
        barrier = threading.Barrier(3)
        outcomes = []
        outcomes_lock = threading.Lock()

        def grant():
            barrier.wait()
            try:
                ledger.grant("alice", "token", 7)
                result = "granted"
            except InventoryError:
                result = "rejected"
            with outcomes_lock:
                outcomes.append(result)

        threads = [threading.Thread(target=grant) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait()
        for thread in threads:
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive(), "grant thread did not finish")

        self.assertCountEqual(outcomes, ["granted", "rejected"])
        self.assertEqual(ledger.snapshot("alice"), {"token": 7})


if __name__ == "__main__":
    unittest.main()
