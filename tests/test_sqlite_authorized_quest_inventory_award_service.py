"""Tests for atomic session-authorized synthetic quest inventory awards."""
import hashlib
import os
import sqlite3
import tempfile
import threading
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_inventory_service import SqliteAuthorizedInventoryService
from server.sqlite_authorized_quest_inventory_award_service import (
    SqliteAuthorizedQuestInventoryAwardService,
)
from server.sqlite_quest_inventory_award_store import (
    QuestInventoryAwardConflict,
    QuestInventoryAwardError,
)
from server.sqlite_session_store import SqliteSessionStore


class HostileConnection(sqlite3.Connection):
    """A connection subclass whose Python execute override must not run."""

    execute_calls = 0

    def execute(self, *args, **kwargs):
        type(self).execute_calls += 1
        raise AssertionError("connection subclass execute hook was executed")


class SqliteAuthorizedQuestInventoryAwardServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "quest-inventory.sqlite3")
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db.close)
        self.db.execute(
            """CREATE TABLE characters (
                id INTEGER PRIMARY KEY,
                account_id INTEGER NOT NULL
            )"""
        )
        self.db.executemany(
            "INSERT INTO characters(id, account_id) VALUES (?, ?)",
            ((101, 1), (202, 2)),
        )
        self.db.commit()
        self.now = [7000.0]
        self.service = SqliteAuthorizedQuestInventoryAwardService(
            self.db, ttl_seconds=30, clock=lambda: self.now[0]
        )
        self.owner_token = self.service.sessions.issue(1)
        self.other_token = self.service.sessions.issue(2)
        self.inventory = SqliteAuthorizedInventoryService(
            self.db, ttl_seconds=30, clock=lambda: self.now[0]
        )
        self.inventory.create(self.owner_token, 101, capacity=4, max_stack=10)

    def test_owner_receives_item_once_in_authoritative_inventory(self):
        result = self.service.grant_once(
            self.owner_token, 101, "quest-7-award", 0, 7, "gem", 3
        )
        self.assertTrue(result.awarded)
        self.assertFalse(result.replayed)
        self.assertEqual(result.snapshot.count("gem"), 3)
        self.assertEqual(result.snapshot.revision, 1)
        self.assertEqual(
            self.inventory.get(self.owner_token, 101), result.snapshot
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM quest_inventory_awards").fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            1,
        )

    def test_exact_retry_returns_original_receipt_without_double_grant(self):
        first = self.service.grant_once(
            self.owner_token, 101, "quest-7-award", 0, 7, "gem", 3
        )
        self.inventory.apply(
            self.owner_token, 101, "later-potion", 1, [("potion", 1)]
        )
        replay = self.service.grant_once(
            self.owner_token, 101, "quest-7-award", 0, 7, "gem", 3
        )
        self.assertFalse(replay.awarded)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, first.snapshot)
        current = self.inventory.get(self.owner_token, 101)
        self.assertEqual(current.count("gem"), 3)
        self.assertEqual(current.count("potion"), 1)
        self.assertEqual(current.revision, 2)

    def test_same_quest_item_cannot_be_awarded_with_a_new_request(self):
        self.service.grant_once(
            self.owner_token, 101, "quest-7-award", 0, 7, "gem", 3
        )
        with self.assertRaises(QuestInventoryAwardConflict):
            self.service.grant_once(
                self.owner_token, 101, "quest-7-second", 1, 7, "gem", 3
            )
        self.assertEqual(self.inventory.get(self.owner_token, 101).count("gem"), 3)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            1,
        )

    def test_request_id_cannot_be_reused_for_a_different_payload(self):
        self.service.grant_once(
            self.owner_token, 101, "stable-award", 0, 7, "gem", 2
        )
        with self.assertRaises(QuestInventoryAwardConflict):
            self.service.grant_once(
                self.owner_token, 101, "stable-award", 1, 8, "potion", 1
            )
        self.assertEqual(self.inventory.get(self.owner_token, 101).items, (("gem", 2),))

    def test_foreign_account_cannot_grant(self):
        with self.assertRaises(SessionError):
            self.service.grant_once(
                self.other_token, 101, "foreign-award", 0, 7, "gem", 1
            )
        self.assertEqual(self.inventory.get(self.owner_token, 101).items, ())
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM quest_inventory_awards").fetchone()[0],
            0,
        )

    def test_expired_and_revoked_sessions_cannot_grant(self):
        self.now[0] = 7030.0
        with self.assertRaises(SessionError):
            self.service.grant_once(
                self.owner_token, 101, "expired-award", 0, 7, "gem", 1
            )
        self.now[0] = 7000.0
        self.assertTrue(self.service.sessions.revoke(self.owner_token))
        with self.assertRaises(SessionError):
            self.service.grant_once(
                self.owner_token, 101, "revoked-award", 0, 7, "gem", 1
            )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM quest_inventory_awards").fetchone()[0],
            0,
        )

    def test_inventory_failure_rolls_back_award_receipt(self):
        self.inventory.apply(
            self.owner_token, 101, "fill-stack", 0, [("gem", 9)]
        )
        with self.assertRaises(ValueError):
            self.service.grant_once(
                self.owner_token, 101, "too-many-gems", 1, 7, "gem", 2
            )
        self.assertEqual(self.inventory.get(self.owner_token, 101).count("gem"), 9)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM quest_inventory_awards").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            1,
        )

    def test_invalid_values_fail_closed(self):
        invalid = (
            (True, "gem", 1),
            (-1, "gem", 1),
            (7, "bad item", 1),
            (7, "gem", True),
            (7, "gem", 0),
        )
        for quest_id, item_id, quantity in invalid:
            with self.subTest(quest_id=quest_id, item_id=item_id, quantity=quantity):
                with self.assertRaises(QuestInventoryAwardError):
                    self.service.grant_once(
                        self.owner_token, 101, "invalid-" + str(len(invalid)),
                        0, quest_id, item_id, quantity,
                    )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM quest_inventory_awards").fetchone()[0],
            0,
        )

    def test_missing_ownership_schema_has_no_database_side_effects(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        with self.assertRaisesRegex(ValueError, "characters"):
            SqliteAuthorizedQuestInventoryAwardService(db)
        tables = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertEqual(tables, set())

    def test_session_revocation_serializes_with_inventory_award(self):
        entered = threading.Event()
        release = threading.Event()
        revoke_started = threading.Event()
        revoke_done = threading.Event()
        outcome = {}
        original_apply = self.service._inventory._apply_quest_award

        def paused_apply(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test did not release inventory award")
            return original_apply(*args, **kwargs)

        self.service._inventory._apply_quest_award = paused_apply

        def grant():
            try:
                outcome["award"] = self.service.grant_once(
                    self.owner_token, 101, "atomic-revoke-award",
                    0, 9, "gem", 2,
                )
            except BaseException as exc:
                outcome["grant_error"] = exc

        def revoke():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                sessions = SqliteSessionStore(
                    connection, ttl_seconds=30, clock=lambda: self.now[0]
                )
                revoke_started.set()
                outcome["revoked"] = sessions.revoke(self.owner_token)
            except BaseException as exc:
                outcome["revoke_error"] = exc
            finally:
                connection.close()
                revoke_done.set()

        grant_thread = threading.Thread(target=grant)
        revoke_thread = threading.Thread(target=revoke)
        grant_thread.start()
        self.assertTrue(entered.wait(5))
        revoke_thread.start()
        self.assertTrue(revoke_started.wait(5))
        try:
            self.assertFalse(revoke_done.wait(0.2))
        finally:
            release.set()
        grant_thread.join(5)
        revoke_thread.join(5)
        self.assertFalse(grant_thread.is_alive())
        self.assertFalse(revoke_thread.is_alive())
        self.assertNotIn("grant_error", outcome)
        self.assertNotIn("revoke_error", outcome)
        self.assertTrue(outcome["revoked"])
        self.assertTrue(outcome["award"].awarded)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM quest_inventory_awards").fetchone()[0],
            1,
        )
        with self.assertRaises(SessionError):
            self.service.grant_once(
                self.owner_token, 101, "after-revoke", 1, 10, "potion", 1
            )


    def test_revocation_committing_first_prevents_concurrent_quest_award(self):
        revoke_delete_started = threading.Event()
        release_revoke = threading.Event()
        grant_begin_attempted = threading.Event()
        revoke_outcome = {}
        grant_outcome = {}

        revoke_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        revoke_store = SqliteSessionStore(
            revoke_db, ttl_seconds=30, clock=lambda: self.now[0]
        )

        def pause_after_revoke_lock(sql):
            normalized = " ".join(sql.strip().upper().split())
            if normalized.startswith("DELETE FROM DURABLE_SESSIONS"):
                revoke_delete_started.set()
                if not release_revoke.wait(5):
                    raise TimeoutError("test did not release revocation")

        def observe_grant_begin(sql):
            if sql.strip().upper() == "BEGIN IMMEDIATE":
                grant_begin_attempted.set()

        revoke_db.set_trace_callback(pause_after_revoke_lock)
        self.db.set_trace_callback(observe_grant_begin)

        def revoke():
            try:
                revoke_outcome["revoked"] = revoke_store.revoke(
                    self.owner_token
                )
            except BaseException as exc:
                revoke_outcome["error"] = exc

        def grant():
            try:
                grant_outcome["award"] = self.service.grant_once(
                    self.owner_token, 101, "revoke-wins-award",
                    0, 11, "gem", 2,
                )
            except BaseException as exc:
                grant_outcome["error"] = exc

        revoke_thread = threading.Thread(target=revoke)
        grant_thread = threading.Thread(target=grant)
        revoke_thread.start()
        try:
            self.assertTrue(revoke_delete_started.wait(5))
            grant_thread.start()
            self.assertTrue(grant_begin_attempted.wait(5))
            self.assertFalse(grant_outcome)
        finally:
            release_revoke.set()

        revoke_thread.join(5)
        grant_thread.join(5)
        self.addCleanup(revoke_db.close)
        self.db.set_trace_callback(None)
        self.assertFalse(revoke_thread.is_alive())
        self.assertFalse(grant_thread.is_alive())
        self.assertNotIn("error", revoke_outcome)
        self.assertTrue(revoke_outcome["revoked"])
        self.assertIsInstance(grant_outcome.get("error"), SessionError)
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
        # Revocation invalidates the bearer token; inspect the store directly.
        self.assertEqual(self.service._inventory.get("101").items, ())
        self.assertFalse(self.db.in_transaction)

    def test_sqlite_connection_subclass_is_rejected_before_execute_hook(self):
        HostileConnection.execute_calls = 0
        connection = sqlite3.connect(
            ":memory:", isolation_level=None, factory=HostileConnection
        )
        self.addCleanup(connection.close)
        with self.assertRaisesRegex(TypeError, "sqlite connection required"):
            SqliteAuthorizedQuestInventoryAwardService(connection)
        self.assertEqual(HostileConnection.execute_calls, 0)


    def test_request_id_cannot_replay_another_characters_quest_award(self):
        self.inventory.create(self.other_token, 202, capacity=4, max_stack=10)
        first = self.service.grant_once(
            self.owner_token, 101, "shared-quest-request", 0, 7, "gem", 2
        )
        self.assertTrue(first.awarded)

        with self.assertRaises(QuestInventoryAwardConflict):
            self.service.grant_once(
                self.other_token, 202, "shared-quest-request", 0, 8, "potion", 1
            )

        self.assertEqual(
            self.inventory.get(self.owner_token, 101).items, (("gem", 2),)
        )
        self.assertEqual(self.inventory.get(self.other_token, 202).items, ())
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards "
                "WHERE request_id='shared-quest-request'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_concurrent_cross_character_request_id_has_one_winner(self):
        self.inventory.create(self.other_token, 202, capacity=4, max_stack=10)
        connections = [
            sqlite3.connect(
                self.path, timeout=10, isolation_level=None,
                check_same_thread=False,
            )
            for _ in range(2)
        ]
        self.addCleanup(lambda: [connection.close() for connection in connections])
        services = [
            SqliteAuthorizedQuestInventoryAwardService(
                connection, ttl_seconds=30, clock=lambda: self.now[0]
            )
            for connection in connections
        ]
        barrier = threading.Barrier(2)
        outcomes = []
        outcome_lock = threading.Lock()

        def award(service, token, character_id, quest_id, item_id):
            try:
                barrier.wait(5)
                result = service.grant_once(
                    token, character_id, "concurrent-shared-request",
                    0, quest_id, item_id, 1,
                )
                outcome = ("awarded", result)
            except QuestInventoryAwardConflict as exc:
                outcome = ("conflict", exc)
            except BaseException as exc:
                outcome = ("error", exc)
            with outcome_lock:
                outcomes.append(outcome)

        threads = [
            threading.Thread(
                target=award,
                args=(services[0], self.owner_token, 101, 21, "gem"),
            ),
            threading.Thread(
                target=award,
                args=(services[1], self.other_token, 202, 22, "potion"),
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(len(outcomes), 2)
        self.assertFalse(
            [outcome for outcome in outcomes if outcome[0] == "error"],
            outcomes,
        )
        self.assertEqual(
            sorted(outcome[0] for outcome in outcomes),
            ["awarded", "conflict"],
        )
        owner_items = self.inventory.get(self.owner_token, 101).items
        other_items = self.inventory.get(self.other_token, 202).items
        self.assertIn(owner_items, ((), (("gem", 1),)))
        self.assertIn(other_items, ((), (("potion", 1),)))
        self.assertEqual(bool(owner_items) + bool(other_items), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards "
                "WHERE request_id='concurrent-shared-request'"
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_concurrent_identical_request_replays_one_committed_award(self):
        connections = [
            sqlite3.connect(
                self.path, timeout=10, isolation_level=None,
                check_same_thread=False,
            )
            for _ in range(2)
        ]
        self.addCleanup(lambda: [connection.close() for connection in connections])
        services = [
            SqliteAuthorizedQuestInventoryAwardService(
                connection, ttl_seconds=30, clock=lambda: self.now[0]
            )
            for connection in connections
        ]
        barrier = threading.Barrier(2)
        outcomes = []
        outcome_lock = threading.Lock()

        def award(service):
            try:
                barrier.wait(5)
                result = service.grant_once(
                    self.owner_token, 101, "concurrent-identical-award",
                    0, 31, "gem", 3,
                )
                outcome = ("ok", result)
            except BaseException as exc:
                outcome = ("error", exc)
            with outcome_lock:
                outcomes.append(outcome)

        threads = [
            threading.Thread(target=award, args=(services[0],)),
            threading.Thread(target=award, args=(services[1],)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(len(outcomes), 2)
        self.assertFalse(
            [outcome for outcome in outcomes if outcome[0] == "error"],
            outcomes,
        )
        results = [outcome[1] for outcome in outcomes]
        self.assertEqual(sum(result.awarded for result in results), 1)
        self.assertEqual(sum(result.replayed for result in results), 1)
        self.assertEqual(results[0].snapshot, results[1].snapshot)
        current = self.inventory.get(self.owner_token, 101)
        self.assertEqual(current.items, (("gem", 3),))
        self.assertEqual(current.revision, 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards "
                "WHERE request_id='concurrent-identical-award'"
            ).fetchone()[0],
            1,
        )
        mutation_id = "quest-" + hashlib.sha256(
            b"concurrent-identical-award"
        ).hexdigest()
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_mutations WHERE request_id=?",
                (mutation_id,),
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_concurrent_distinct_requests_cannot_award_same_quest_item_twice(self):
        connection = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(connection.close)
        other_service = SqliteAuthorizedQuestInventoryAwardService(
            connection, ttl_seconds=30, clock=lambda: self.now[0]
        )
        barrier = threading.Barrier(2)
        outcomes = []
        outcome_lock = threading.Lock()

        def award(service, request_id):
            try:
                barrier.wait(5)
                result = service.grant_once(
                    self.owner_token, 101, request_id,
                    0, 77, "gem", 2,
                )
                outcome = ("awarded", result)
            except QuestInventoryAwardConflict as exc:
                outcome = ("conflict", exc)
            except BaseException as exc:
                outcome = ("error", exc)
            with outcome_lock:
                outcomes.append(outcome)

        threads = [
            threading.Thread(
                target=award, args=(self.service, "quest-77-attempt-a")
            ),
            threading.Thread(
                target=award, args=(other_service, "quest-77-attempt-b")
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(len(outcomes), 2)
        self.assertFalse(
            [outcome for outcome in outcomes if outcome[0] == "error"],
            outcomes,
        )
        self.assertCountEqual(
            [outcome[0] for outcome in outcomes], ["awarded", "conflict"]
        )
        snapshot = self.inventory.get(self.owner_token, 101)
        self.assertEqual(snapshot.items, (("gem", 2),))
        self.assertEqual(snapshot.revision, 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards "
                "WHERE character_id='101' AND quest_id=77 AND item_id='gem'"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(connection.in_transaction)


    def test_same_quest_item_can_be_awarded_once_per_distinct_character(self):
        self.inventory.create(self.other_token, 202, capacity=4, max_stack=10)
        connections = [
            sqlite3.connect(
                self.path, timeout=10, isolation_level=None,
                check_same_thread=False,
            )
            for _ in range(2)
        ]
        self.addCleanup(lambda: [connection.close() for connection in connections])
        services = [
            SqliteAuthorizedQuestInventoryAwardService(
                connection, ttl_seconds=30, clock=lambda: self.now[0]
            )
            for connection in connections
        ]
        barrier = threading.Barrier(2)
        outcomes = []
        outcome_lock = threading.Lock()

        def award(service, token, character_id, request_id):
            try:
                barrier.wait(5)
                result = service.grant_once(
                    token, character_id, request_id, 0, 77, "gem", 2
                )
                outcome = ("awarded", result)
            except BaseException as exc:
                outcome = ("error", exc)
            with outcome_lock:
                outcomes.append(outcome)

        threads = [
            threading.Thread(
                target=award,
                args=(services[0], self.owner_token, 101, "character-101-quest-77"),
            ),
            threading.Thread(
                target=award,
                args=(services[1], self.other_token, 202, "character-202-quest-77"),
            ),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(len(outcomes), 2)
        self.assertFalse(
            [outcome for outcome in outcomes if outcome[0] == "error"],
            outcomes,
        )
        self.assertEqual([outcome[0] for outcome in outcomes], ["awarded", "awarded"])
        owner = self.inventory.get(self.owner_token, 101)
        other = self.inventory.get(self.other_token, 202)
        self.assertEqual(owner.items, (("gem", 2),))
        self.assertEqual(other.items, (("gem", 2),))
        self.assertEqual((owner.revision, other.revision), (1, 1))

        # Each character can independently replay its own committed award.
        for service, token, character_id, request_id, original in (
            (services[0], self.owner_token, 101, "character-101-quest-77", owner),
            (services[1], self.other_token, 202, "character-202-quest-77", other),
        ):
            replay = service.grant_once(
                token, character_id, request_id, 0, 77, "gem", 2
            )
            self.assertTrue(replay.replayed)
            self.assertFalse(replay.awarded)
            self.assertEqual(replay.snapshot, original)

        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards "
                "WHERE quest_id=77 AND item_id='gem'"
            ).fetchone()[0],
            2,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            2,
        )
        self.assertFalse(self.db.in_transaction)
        self.assertTrue(all(not connection.in_transaction for connection in connections))

    def test_integrity_audit_links_award_to_inventory_mutation_read_only(self):
        self.service.grant_once(
            self.owner_token, 101, "audit-linked-award", 0, 91, "gem", 2
        )

        report = self.service._awards.verify_integrity()

        self.assertEqual(
            report,
            {"awards": 1, "linked_inventory_mutations": 1},
        )
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.inventory.get(self.owner_token, 101).items, (("gem", 2),))

    def test_integrity_audit_rejects_caller_owned_transaction_without_ending_it(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            with self.assertRaisesRegex(ValueError, "active transaction"):
                self.service._awards.verify_integrity()
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()
        self.assertFalse(self.db.in_transaction)


    def test_integrity_audit_rejects_unpaired_reserved_inventory_mutation(self):
        mutation_id = self.service._awards._mutation_id(
            "orphaned-audit-award"
        )
        self.service._inventory._apply_quest_award(
            "101", mutation_id, 0, [("gem", 1)]
        )

        with self.assertRaisesRegex(
            QuestInventoryAwardError,
            "unpaired reserved quest inventory mutation",
        ):
            self.service._awards.verify_integrity()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.inventory.get(self.owner_token, 101).items,
            (("gem", 1),),
        )


    def test_integrity_audit_accepts_empty_award_history(self):
        report = self.service._awards.verify_integrity()

        self.assertEqual(
            report,
            {"awards": 0, "linked_inventory_mutations": 0},
        )
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            0,
        )



if __name__ == "__main__":
    unittest.main()
