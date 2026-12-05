"""Revoked durable sessions cannot read combat snapshots after restart."""
import os
import sqlite3
import tempfile
import unittest

from server.combat import Battle, Fighter
from server.sessions import SessionError
from server.sqlite_authorized_combat_service import SqliteAuthorizedCombatService


class CombatRevokedSessionReadRestartTests(unittest.TestCase):
    def test_revoked_session_cannot_read_battle_after_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "combat.sqlite3")
            now = [9000.0]
            db = sqlite3.connect(path, timeout=10, isolation_level=None)
            db.execute(
                "CREATE TABLE characters (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
            )
            db.execute("INSERT INTO characters(id, account_id) VALUES (101, 1)")
            service = SqliteAuthorizedCombatService(
                db, ttl_seconds=300, clock=lambda: now[0]
            )
            token = service.sessions.issue(1)
            service.create(
                token,
                101,
                "private-battle",
                Battle(Fighter(101, 20, 7, 2), Fighter(9001, 10, 3, 4), 101),
            )
            service.attack(
                token, 101, "private-battle", "read-baseline-turn", 0, 101
            )
            self.assertTrue(service.sessions.revoke(token))
            db.close()

            reopened = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                restored = SqliteAuthorizedCombatService(
                    reopened, ttl_seconds=300, clock=lambda: now[0]
                )
                with self.assertRaises(SessionError):
                    restored.get(token, 101, "private-battle")

                self.assertEqual(
                    reopened.execute(
                        "SELECT count(*) FROM combat_mutations"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    restored.verify_integrity(),
                    {
                        "battles": 1,
                        "mutations": 1,
                        "verified_transitions": 1,
                        "anchored_battles": 1,
                        "unanchored_battles": 0,
                    },
                )
                self.assertFalse(reopened.in_transaction)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
