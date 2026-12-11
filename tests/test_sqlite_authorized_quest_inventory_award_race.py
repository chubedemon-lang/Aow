"""Cross-connection race regression for unique synthetic quest rewards."""
import os
import sqlite3
import tempfile
import threading
import unittest

from server.sqlite_authorized_inventory_service import (
    SqliteAuthorizedInventoryService,
)
from server.sqlite_authorized_quest_inventory_award_service import (
    SqliteAuthorizedQuestInventoryAwardService,
)
from server.sqlite_quest_inventory_award_store import QuestInventoryAwardConflict


class QuestInventoryAwardRaceTests(unittest.TestCase):
    def test_two_connections_cannot_grant_same_quest_item_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "quest-award-race.sqlite3")
            now = [21000.0]
            setup = sqlite3.connect(path, timeout=10, isolation_level=None)
            setup.execute(
                "CREATE TABLE characters (id INTEGER PRIMARY KEY, "
                "account_id INTEGER NOT NULL)"
            )
            setup.execute(
                "INSERT INTO characters(id, account_id) VALUES (101, 1)"
            )
            initial = SqliteAuthorizedQuestInventoryAwardService(
                setup, ttl_seconds=300, clock=lambda: now[0]
            )
            inventory = SqliteAuthorizedInventoryService(
                setup, ttl_seconds=300, clock=lambda: now[0]
            )
            token = initial.sessions.issue(1)
            inventory.create(token, 101, capacity=5, max_stack=10)
            setup.close()

            barrier = threading.Barrier(2)
            outcomes = []
            errors = []
            lock = threading.Lock()

            def worker(request_id):
                connection = sqlite3.connect(
                    path, timeout=10, isolation_level=None
                )
                try:
                    service = SqliteAuthorizedQuestInventoryAwardService(
                        connection, ttl_seconds=300, clock=lambda: now[0]
                    )
                    barrier.wait(timeout=5)
                    try:
                        result = service.grant_once(
                            token, 101, request_id, 0, 31, "gem", 2
                        )
                        outcome = "awarded" if result.awarded else "replayed"
                    except QuestInventoryAwardConflict:
                        outcome = "conflict"
                    with lock:
                        outcomes.append(outcome)
                except BaseException as exc:
                    with lock:
                        errors.append(exc)
                finally:
                    connection.close()

            threads = [
                threading.Thread(target=worker, args=(request_id,))
                for request_id in ("quest-race-a", "quest-race-b")
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=15)

            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertEqual(errors, [])
            self.assertCountEqual(outcomes, ["awarded", "conflict"])

            verify = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                restored_inventory = SqliteAuthorizedInventoryService(
                    verify, ttl_seconds=300, clock=lambda: now[0]
                )
                snapshot = restored_inventory.get(token, 101)
                self.assertEqual(snapshot.count("gem"), 2)
                self.assertEqual(snapshot.revision, 1)
                self.assertEqual(
                    verify.execute(
                        "SELECT count(*) FROM quest_inventory_awards"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    verify.execute(
                        "SELECT count(*) FROM inventory_mutations"
                    ).fetchone()[0],
                    1,
                )
                self.assertFalse(verify.in_transaction)
            finally:
                verify.close()


if __name__ == "__main__":
    unittest.main()
