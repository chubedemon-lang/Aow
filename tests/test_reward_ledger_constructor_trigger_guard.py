"""Constructor-time trigger rejection for the synthetic reward ledger."""
import sqlite3
import unittest

from server.sqlite_reward_ledger import RewardConflict, SqliteRewardLedger


class RewardLedgerConstructorTriggerTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.ledger = SqliteRewardLedger(self.db)

    def tearDown(self):
        self.db.close()

    def _assert_constructor_rejects_trigger(self, *, temporary):
        prefix = "CREATE TEMP TRIGGER" if temporary else "CREATE TRIGGER"
        self.db.execute(
            prefix + """ unexpected_reward_trigger
                AFTER INSERT ON reward_receipts
                BEGIN SELECT 1; END"""
        )

        with self.assertRaisesRegex(
            RewardConflict, "unexpected reward ledger trigger"
        ):
            SqliteRewardLedger(self.db)

        # Rejection must not mutate or remove the operator-supplied trigger.
        catalog = "sqlite_temp_master" if temporary else "sqlite_master"
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM " + catalog +
                " WHERE type='trigger' AND tbl_name='reward_receipts'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)

    def test_constructor_rejects_persistent_reward_trigger(self):
        self._assert_constructor_rejects_trigger(temporary=False)

    def test_constructor_rejects_temporary_reward_trigger(self):
        self._assert_constructor_rejects_trigger(temporary=True)


if __name__ == "__main__":
    unittest.main()
