"""Atomic batch-consumption tests for the synthetic inventory ledger.

These tests define no AOW recipe, item, or packet semantics.
"""
import unittest

from server.inventory_ledger import InventoryError, InventoryLedger, ItemDefinition


class InventoryBatchConsumptionTests(unittest.TestCase):
    def setUp(self):
        self.ledger = InventoryLedger(
            {
                "wood": ItemDefinition("wood", 99),
                "ore": ItemDefinition("ore", 99),
                "potion": ItemDefinition("potion", 10),
            },
            slot_limit=4,
        )
        self.ledger.grant("alice", "wood", 8)
        self.ledger.grant("alice", "ore", 3)
        self.ledger.grant("bob", "wood", 2)

    def test_consumes_multiple_stacks_in_one_result(self):
        result = self.ledger.consume_many("alice", {"wood": 5, "ore": 2})
        self.assertEqual(result, {"wood": 3, "ore": 1})
        self.assertEqual(self.ledger.snapshot("bob"), {"wood": 2})

    def test_failed_late_requirement_does_not_partially_consume(self):
        before = self.ledger.snapshot("alice")
        with self.assertRaisesRegex(InventoryError, "insufficient items"):
            self.ledger.consume_many("alice", {"wood": 5, "ore": 4})
        self.assertEqual(self.ledger.snapshot("alice"), before)

    def test_unknown_item_does_not_mutate_any_stack(self):
        before = self.ledger.snapshot("alice")
        with self.assertRaisesRegex(InventoryError, "unknown item"):
            self.ledger.consume_many("alice", {"wood": 1, "missing": 1})
        self.assertEqual(self.ledger.snapshot("alice"), before)

    def test_consuming_entire_stacks_frees_slots(self):
        self.assertEqual(
            self.ledger.consume_many("alice", {"wood": 8, "ore": 3}), {}
        )
        self.assertEqual(self.ledger.grant("alice", "potion", 1), {"potion": 1})

    def test_rejects_empty_or_non_dict_requirements(self):
        for requirements in ({}, [], None, {"wood": True}, {"wood": 0}):
            with self.subTest(requirements=requirements), self.assertRaises(InventoryError):
                self.ledger.consume_many("alice", requirements)

    def test_rejects_hostile_dict_subclass_before_custom_iteration(self):
        class HostileDict(dict):
            def items(self):
                raise AssertionError("custom items hook must not run")

        with self.assertRaises(InventoryError):
            self.ledger.consume_many("alice", HostileDict({"wood": 1}))

    def test_player_state_is_unchanged_when_player_is_invalid(self):
        before = self.ledger.snapshot("alice")
        with self.assertRaises(InventoryError):
            self.ledger.consume_many("", {"wood": 1})
        self.assertEqual(self.ledger.snapshot("alice"), before)


if __name__ == "__main__":
    unittest.main()
