"""Cross-connection race for distinct combat requests at one revision."""
import os
import sqlite3
import tempfile
import threading
import unittest

from server.combat import Battle, Fighter
from server.sqlite_authorized_combat_service import (
    CombatRevisionConflict,
    SqliteAuthorizedCombatService,
)


class CombatDistinctRequestRaceTests(unittest.TestCase):
    def test_distinct_requests_at_same_revision_commit_one_transition(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "combat-distinct-race.sqlite3")
            setup = sqlite3.connect(path, timeout=10, isolation_level=None)
            setup.execute(
                "CREATE TABLE characters (id INTEGER PRIMARY KEY, "
                "account_id INTEGER NOT NULL)"
            )
            setup.execute(
                "INSERT INTO characters(id, account_id) VALUES (101, 1)"
            )
            clock = lambda: 42000.0
            initial = SqliteAuthorizedCombatService(
                setup, ttl_seconds=300, clock=clock
            )
            token = initial.sessions.issue(1)
            initial.create(
                token, 101, "battle-race",
                Battle(Fighter(101, 20, 7, 2), Fighter(9001, 10, 3, 4), 101),
            )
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
                    service = SqliteAuthorizedCombatService(
                        connection, ttl_seconds=300, clock=clock
                    )
                    barrier.wait(timeout=5)
                    try:
                        result = service.attack(
                            token, 101, "battle-race", request_id, 0, 101
                        )
                        outcome = ("committed", result.snapshot.revision)
                    except CombatRevisionConflict:
                        outcome = ("stale", None)
                    with lock:
                        outcomes.append(outcome)
                except BaseException as exc:
                    with lock:
                        errors.append(exc)
                finally:
                    connection.close()

            threads = [
                threading.Thread(target=worker, args=(request_id,))
                for request_id in ("distinct-action-a", "distinct-action-b")
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=15)

            self.assertFalse(any(thread.is_alive() for thread in threads))
            self.assertEqual(errors, [])
            self.assertEqual(
                sum(outcome[0] == "committed" for outcome in outcomes), 1
            )
            self.assertEqual(
                sum(outcome[0] == "stale" for outcome in outcomes), 1
            )

            verify = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                restored = SqliteAuthorizedCombatService(
                    verify, ttl_seconds=300, clock=clock
                )
                snapshot = restored.get(token, 101, "battle-race")
                self.assertEqual(snapshot.revision, 1)
                self.assertEqual(snapshot.battle.turn, 1)
                self.assertEqual(
                    verify.execute(
                        "SELECT count(*) FROM combat_mutations"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    verify.execute(
                        "SELECT count(*) FROM combat_mutations "
                        "WHERE request_id IN (?, ?)",
                        ("distinct-action-a", "distinct-action-b"),
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    restored.verify_integrity()["mutations"], 1
                )
                self.assertFalse(verify.in_transaction)
            finally:
                verify.close()


if __name__ == "__main__":
    unittest.main()
