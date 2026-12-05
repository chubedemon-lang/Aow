"""Restart regressions for session-authorized synthetic quest inventory awards."""
import os
import sqlite3
import tempfile
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_inventory_service import (
    SqliteAuthorizedInventoryService,
)
from server.sqlite_authorized_quest_inventory_award_service import (
    SqliteAuthorizedQuestInventoryAwardService,
)


class QuestAwardSessionRestartTests(unittest.TestCase):
    def test_award_replay_is_durable_but_revoked_session_cannot_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "quest-award.sqlite3")
            now = [9000.0]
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
            inventory.create(token, 101, capacity=4, max_stack=10)
            first = awards.grant_once(
                token, 101, "quest-12-award", 0, 12, "gem", 3
            )
            self.assertTrue(first.awarded)
            self.assertFalse(first.replayed)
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
                replay = restored_awards.grant_once(
                    token, 101, "quest-12-award", 0, 12, "gem", 3
                )
                self.assertFalse(replay.awarded)
                self.assertTrue(replay.replayed)
                self.assertEqual(replay.snapshot, first.snapshot)

                current = restored_inventory.get(token, 101)
                self.assertEqual(current.count("gem"), 3)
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

                self.assertTrue(restored_awards.sessions.revoke(token))
                with self.assertRaises(SessionError):
                    restored_awards.grant_once(
                        token, 101, "quest-12-award", 0, 12, "gem", 3
                    )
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
                self.assertFalse(reopened.in_transaction)
            finally:
                reopened.close()


if __name__ == "__main__":
    unittest.main()
