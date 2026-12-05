"""Restart regression for durable combat idempotency-key conflicts."""
import os
import sqlite3
import tempfile
import unittest

from server.combat import Battle, Fighter
from server.sqlite_authorized_combat_service import (
    CombatOperationConflict,
    SqliteAuthorizedCombatService,
)


class CombatIdempotencyRestartTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "combat.sqlite3")
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.execute(
            "CREATE TABLE characters (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        self.db.execute("INSERT INTO characters(id, account_id) VALUES (101, 1)")
        self.db.commit()
        self.clock = lambda: 5000.0
        self.service = SqliteAuthorizedCombatService(
            self.db, ttl_seconds=30, clock=self.clock
        )
        self.token = self.service.sessions.issue(1)
        self.service.create(
            self.token,
            101,
            "restart-battle",
            Battle(Fighter(101, 20, 7, 2), Fighter(9001, 10, 3, 4), 101),
        )

    def test_reused_request_id_with_different_actor_conflicts_after_restart(self):
        original = self.service.attack(
            self.token, 101, "restart-battle", "durable-turn", 0, 101
        )
        self.assertFalse(original.replayed)
        self.db.close()

        reopened = sqlite3.connect(
            self.path, timeout=10, isolation_level=None
        )
        self.addCleanup(reopened.close)
        service = SqliteAuthorizedCombatService(
            reopened, ttl_seconds=30, clock=self.clock
        )

        with self.assertRaises(CombatOperationConflict):
            service.attack(
                self.token, 101, "restart-battle", "durable-turn", 0, 9001
            )

        replay = service.attack(
            self.token, 101, "restart-battle", "durable-turn", 0, 101
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, original.snapshot)
        self.assertEqual(replay.event, original.event)
        self.assertEqual(
            reopened.execute(
                "SELECT count(*) FROM combat_mutations WHERE request_id=?",
                ("durable-turn",),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            service.verify_integrity(),
            {
                "battles": 1,
                "mutations": 1,
                "verified_transitions": 1,
                "anchored_battles": 1,
                "unanchored_battles": 0,
            },
        )
        self.assertFalse(reopened.in_transaction)


if __name__ == "__main__":
    unittest.main()
