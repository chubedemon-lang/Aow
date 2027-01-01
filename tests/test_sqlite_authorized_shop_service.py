"""Session ownership tests for synthetic durable shop purchases only."""
import os
import sqlite3
import tempfile
import threading
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_shop_service import SqliteAuthorizedShopService
from server.sqlite_inventory_store import SqliteInventoryStore
from server.sqlite_player_state_store import SqlitePlayerStateStore
from server.sqlite_shop_store import (
    ShopOffer, ShopPurchase, ShopOperationConflict, ShopStoreError,
)
from server.sqlite_session_store import SqliteSessionStore


class HostileOffers(dict):
    """A catalog mapping whose overridden items() hook must not run."""

    items_calls = 0

    def items(self):
        type(self).items_calls += 1
        raise AssertionError("offers subclass items hook was executed")


class SqliteAuthorizedShopServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "authorized-shop.sqlite3")
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None, check_same_thread=False)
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
        self.now = [3000.0]
        self.offers = {
            "potion-pack": ShopOffer("potion-pack", "potion", 12),
            "rare-token": ShopOffer("rare-token", "token", 40),
        }
        self.service = SqliteAuthorizedShopService(
            self.db, self.offers, max_purchase_quantity=5,
            ttl_seconds=30, clock=lambda: self.now[0],
        )
        self.players = SqlitePlayerStateStore(self.db)
        self.inventory = SqliteInventoryStore(self.db)
        self.players.create("101", level=3, experience=17, currency=100)
        self.inventory.create("101", capacity=3, max_stack=10)
        self.players.create("202", currency=50)
        self.inventory.create("202", capacity=3, max_stack=10)
        self.owner_token = self.service.sessions.issue(1)
        self.other_token = self.service.sessions.issue(2)

    def test_owner_can_purchase_and_both_snapshots_advance(self):
        result = self.service.purchase(
            self.owner_token, 101, "buy-1", 0, 0, "potion-pack", 2
        )
        self.assertIsInstance(result, ShopPurchase)
        self.assertFalse(result.replayed)
        self.assertEqual(result.total, 24)
        self.assertEqual(result.player.currency, 76)
        self.assertEqual(result.player.revision, 1)
        self.assertEqual(result.inventory.count("potion"), 2)
        self.assertEqual(result.inventory.revision, 1)
        self.assertEqual(self.players.get("101"), result.player)
        self.assertEqual(self.inventory.get("101"), result.inventory)

    def test_foreign_account_cannot_purchase_for_owned_character(self):
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.other_token, 101, "foreign-buy", 0, 0, "potion-pack", 1
            )
        self.assertEqual(self.players.get("101").currency, 100)
        self.assertEqual(self.inventory.get("101").items, ())
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            0,
        )

    def test_unknown_and_foreign_character_have_same_authorization_error(self):
        messages = []
        for character_id in (202, 999):
            with self.assertRaises(SessionError) as caught:
                self.service.purchase(
                    self.owner_token, character_id,
                    "hidden-" + str(character_id), 0, 0, "potion-pack", 1,
                )
            messages.append(str(caught.exception))
        self.assertEqual(messages[0], messages[1])
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            0,
        )

    def test_expired_session_cannot_purchase(self):
        self.now[0] = 3030.0
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.owner_token, 101, "expired-buy", 0, 0, "potion-pack", 1
            )
        self.assertEqual(self.players.get("101").currency, 100)
        self.assertEqual(self.inventory.get("101").items, ())
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            0,
        )

    def test_revoked_session_cannot_purchase(self):
        self.assertTrue(self.service.sessions.revoke(self.owner_token))
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.owner_token, 101, "revoked-buy", 0, 0, "potion-pack", 1
            )
        self.assertEqual(self.players.get("101").currency, 100)
        self.assertEqual(self.inventory.get("101").items, ())

    def test_idempotent_replay_is_authorized_again(self):
        first = self.service.purchase(
            self.owner_token, 101, "stable-buy", 0, 0, "potion-pack", 1
        )
        self.service.purchase(
            self.owner_token, 101, "later-buy", 1, 1, "potion-pack", 1
        )
        replay = self.service.purchase(
            self.owner_token, 101, "stable-buy", 0, 0, "potion-pack", 1
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.player, first.player)
        self.assertEqual(replay.inventory, first.inventory)
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.other_token, 101, "stable-buy", 0, 0, "potion-pack", 1
            )
        self.assertEqual(self.players.get("101").currency, 76)
        self.assertEqual(self.inventory.get("101").count("potion"), 2)

    def test_request_id_reuse_across_owned_characters_is_conflict(self):
        first = self.service.purchase(
            self.owner_token, 101, "shared-request-id", 0, 0,
            "potion-pack", 1,
        )
        self.assertEqual(first.player.currency, 88)
        self.assertEqual(first.inventory.count("potion"), 1)

        # The second account is authorized for its own character, but a
        # globally reused id must not replay the first character's receipt.
        with self.assertRaises(ShopOperationConflict):
            self.service.purchase(
                self.other_token, 202, "shared-request-id", 0, 0,
                "potion-pack", 1,
            )

        self.assertEqual(self.players.get("101").currency, 88)
        self.assertEqual(self.inventory.get("101").count("potion"), 1)
        self.assertEqual(self.players.get("202").currency, 50)
        self.assertEqual(self.inventory.get("202").items, ())
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts "
                "WHERE request_id = ?",
                ("shared-request-id",),
            ).fetchone()[0],
            1,
        )

    def test_invalid_character_ids_fail_closed(self):
        for value in (True, 0, -1, "101", None):
            with self.subTest(value=value), self.assertRaises(SessionError):
                self.service.purchase(
                    self.owner_token, value, "invalid-char", 0, 0,
                    "potion-pack", 1,
                )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            0,
        )

    def test_missing_ownership_schema_has_no_database_side_effects(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        with self.assertRaisesRegex(ValueError, "characters"):
            SqliteAuthorizedShopService(
                db, {"potion-pack": self.offers["potion-pack"]}
            )
        tables = {
            row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertNotIn("durable_sessions", tables)
        self.assertNotIn("shop_purchase_receipts", tables)
        self.assertNotIn("player_state_snapshots", tables)
        self.assertNotIn("inventory_snapshots", tables)



    def test_session_revocation_serializes_with_atomic_purchase(self):
        entered = threading.Event()
        release = threading.Event()
        revoke_started = threading.Event()
        revoke_done = threading.Event()
        outcome = {}
        original_purchase = self.service._shop.purchase

        def paused_purchase(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test did not release shop purchase")
            return original_purchase(*args, **kwargs)

        self.service._shop.purchase = paused_purchase

        def purchase():
            try:
                outcome["purchase"] = self.service.purchase(
                    self.owner_token, 101, "atomic-revoke-buy",
                    0, 0, "potion-pack", 1,
                )
            except BaseException as exc:
                outcome["purchase_error"] = exc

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

        purchase_thread = threading.Thread(target=purchase)
        revoke_thread = threading.Thread(target=revoke)
        purchase_thread.start()
        self.assertTrue(entered.wait(5))
        revoke_thread.start()
        self.assertTrue(revoke_started.wait(5))
        try:
            self.assertFalse(
                revoke_done.wait(0.2),
                "session revocation must wait for the authorized purchase",
            )
        finally:
            release.set()
        purchase_thread.join(5)
        revoke_thread.join(5)
        self.assertFalse(purchase_thread.is_alive())
        self.assertFalse(revoke_thread.is_alive())
        self.assertNotIn("purchase_error", outcome)
        self.assertNotIn("revoke_error", outcome)
        self.assertTrue(outcome["revoked"])
        self.assertEqual(outcome["purchase"].total, 12)
        self.assertEqual(self.players.get("101").currency, 88)
        self.assertEqual(self.inventory.get("101").count("potion"), 1)
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.owner_token, 101, "after-revoke",
                1, 1, "potion-pack", 1,
            )


    def test_service_rejects_hostile_catalog_mapping_before_items_hook(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(
            "CREATE TABLE characters(id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        HostileOffers.items_calls = 0
        offers = HostileOffers({
            "potion-pack": ShopOffer("potion-pack", "potion", 12)
        })
        with self.assertRaisesRegex(ValueError, "offer keys"):
            SqliteAuthorizedShopService(connection, offers)
        self.assertEqual(HostileOffers.items_calls, 0)
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertNotIn("durable_sessions", tables)
        self.assertNotIn("shop_purchase_receipts", tables)


    def test_revocation_wins_before_atomic_purchase(self):
        revoke_started = threading.Event()
        release_revoke = threading.Event()
        revoke_done = threading.Event()
        outcome = {}

        def revoke():
            connection = sqlite3.connect(
                self.path, timeout=10, isolation_level=None
            )
            try:
                sessions = SqliteSessionStore(
                    connection, ttl_seconds=30, clock=lambda: self.now[0]
                )
                connection.execute("BEGIN IMMEDIATE")
                # Hold the same write reservation used by revoke() while
                # deleting the digest, so the purchase must wait until commit.
                digest = sessions._digest(self.owner_token)
                deleted = connection.execute(
                    "DELETE FROM durable_sessions WHERE token_hash = ?",
                    (digest,),
                )
                self.assertEqual(deleted.rowcount, 1)
                revoke_started.set()
                if not release_revoke.wait(5):
                    raise TimeoutError("test did not release revocation")
                connection.commit()
                outcome["revoked"] = True
            except BaseException as exc:
                if connection.in_transaction:
                    connection.rollback()
                outcome["revoke_error"] = exc
            finally:
                connection.close()
                revoke_done.set()

        revoke_thread = threading.Thread(target=revoke)
        revoke_thread.start()
        self.assertTrue(revoke_started.wait(5))

        purchase_started = threading.Event()

        def purchase():
            purchase_started.set()
            try:
                outcome["purchase"] = self.service.purchase(
                    self.owner_token, 101, "revoke-wins-shop-buy",
                    0, 0, "potion-pack", 1,
                )
            except BaseException as exc:
                outcome["purchase_error"] = exc

        purchase_thread = threading.Thread(target=purchase)
        purchase_thread.start()
        self.assertTrue(purchase_started.wait(5))
        try:
            self.assertFalse(
                revoke_done.wait(0.2),
                "revocation transaction should remain held until released",
            )
        finally:
            release_revoke.set()
        revoke_thread.join(5)
        purchase_thread.join(5)
        self.assertFalse(revoke_thread.is_alive())
        self.assertFalse(purchase_thread.is_alive())
        self.assertNotIn("revoke_error", outcome)
        self.assertNotIn("purchase", outcome)
        self.assertIsInstance(outcome.get("purchase_error"), SessionError)
        self.assertTrue(outcome["revoked"])
        self.assertEqual(self.players.get("101").currency, 100)
        self.assertEqual(self.inventory.get("101").items, ())
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts "
                "WHERE request_id = ?",
                ("revoke-wins-shop-buy",),
            ).fetchone()[0],
            0,
        )


    def test_committed_purchase_receipt_replays_after_database_reopen(self):
        first = self.service.purchase(
            self.owner_token, 101, "restart-buy", 0, 0, "potion-pack", 2
        )
        self.assertFalse(first.replayed)
        self.assertEqual(first.player.currency, 76)
        self.assertEqual(first.inventory.count("potion"), 2)

        # Simulate process restart after the atomic purchase has committed.
        self.db.close()
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db.close)
        self.service = SqliteAuthorizedShopService(
            self.db, self.offers, max_purchase_quantity=5,
            ttl_seconds=30, clock=lambda: self.now[0],
        )
        self.players = SqlitePlayerStateStore(self.db)
        self.inventory = SqliteInventoryStore(self.db)

        replay = self.service.purchase(
            self.owner_token, 101, "restart-buy", 0, 0, "potion-pack", 2
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay, ShopPurchase(
            first.character_id, first.offer_id, first.quantity, first.total,
            first.player, first.inventory, True,
        ))
        self.assertEqual(self.players.get("101").currency, 76)
        self.assertEqual(self.inventory.get("101").count("potion"), 2)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts WHERE request_id=?",
                ("restart-buy",),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(self.service._shop.verify_integrity()["purchases"], 1)


    def test_exact_receipt_replay_survives_catalog_reprice_and_removal(self):
        first = self.service.purchase(
            self.owner_token, 101, "catalog-drift-buy",
            0, 0, "potion-pack", 2,
        )
        self.assertEqual(first.total, 24)
        self.assertEqual(first.player.currency, 76)
        self.assertEqual(first.inventory.count("potion"), 2)

        # Simulate a restart with a changed catalog: the purchased offer has
        # been removed and the remaining offer has a different price.
        self.db.close()
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        changed_offers = {
            "rare-token": ShopOffer("rare-token", "token", 1),
        }
        self.service = SqliteAuthorizedShopService(
            self.db, changed_offers, max_purchase_quantity=5,
            ttl_seconds=30, clock=lambda: self.now[0],
        )
        self.players = SqlitePlayerStateStore(self.db)
        self.inventory = SqliteInventoryStore(self.db)

        replay = self.service.purchase(
            self.owner_token, 101, "catalog-drift-buy",
            0, 0, "potion-pack", 2,
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.total, 24)
        self.assertEqual(replay.player, first.player)
        self.assertEqual(replay.inventory, first.inventory)
        self.assertEqual(self.players.get("101").currency, 76)
        self.assertEqual(self.inventory.get("101").count("potion"), 2)

        # Reusing the same id for different caller intent must still fail,
        # even though the original offer is absent from the new catalog.
        with self.assertRaises(ShopOperationConflict):
            self.service.purchase(
                self.owner_token, 101, "catalog-drift-buy",
                0, 0, "potion-pack", 3,
            )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts "
                "WHERE request_id = ?",
                ("catalog-drift-buy",),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(self.service._shop.verify_integrity()["purchases"], 1)


    def test_failed_inventory_mutation_rolls_back_entire_shop_purchase(self):
        # Fail after the player debit and inventory row update have begun,
        # but before the inventory audit mutation and shop receipt can commit.
        self.db.execute(
            """CREATE TRIGGER fail_shop_inventory_audit
               BEFORE INSERT ON inventory_mutations
               WHEN NEW.request_id LIKE 'shop-%'
               BEGIN
                   SELECT RAISE(ABORT, 'injected inventory audit failure');
               END"""
        )

        with self.assertRaisesRegex(
            sqlite3.IntegrityError, "injected inventory audit failure"
        ):
            self.service.purchase(
                self.owner_token, 101, "rollback-shop-buy",
                0, 0, "potion-pack", 2,
            )

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.players.get("101").currency, 100)
        self.assertEqual(self.players.get("101").revision, 0)
        self.assertEqual(self.inventory.get("101").items, ())
        self.assertEqual(self.inventory.get("101").revision, 0)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM player_state_mutations "
                "WHERE request_id LIKE 'shop-%'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_mutations "
                "WHERE request_id LIKE 'shop-%'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            0,
        )

        self.db.execute("DROP TRIGGER fail_shop_inventory_audit")
        committed = self.service.purchase(
            self.owner_token, 101, "rollback-shop-buy",
            0, 0, "potion-pack", 2,
        )
        self.assertFalse(committed.replayed)
        self.assertEqual(committed.total, 24)
        self.assertEqual(committed.player.currency, 76)
        self.assertEqual(committed.inventory.count("potion"), 2)
        self.assertEqual(
            self.service._shop.verify_integrity()["purchases"], 1
        )


    def test_concurrent_exact_request_replays_once_across_connections(self):
        # Two independent SQLite connections model separate server workers.
        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(second_db.close)
        second_service = SqliteAuthorizedShopService(
            second_db, self.offers, max_purchase_quantity=5,
            ttl_seconds=30, clock=lambda: self.now[0],
        )

        start = threading.Barrier(3)
        outcomes = []
        errors = []
        outcome_lock = threading.Lock()

        def purchase(service):
            start.wait()
            try:
                result = service.purchase(
                    self.owner_token, 101, "parallel-exact-buy",
                    0, 0, "potion-pack", 1,
                )
                with outcome_lock:
                    outcomes.append(result)
            except BaseException as exc:
                with outcome_lock:
                    errors.append(exc)

        workers = [
            threading.Thread(target=purchase, args=(self.service,)),
            threading.Thread(target=purchase, args=(second_service,)),
        ]
        for worker in workers:
            worker.start()
        start.wait()
        for worker in workers:
            worker.join(5)
            self.assertFalse(worker.is_alive(), "purchase worker did not finish")

        self.assertEqual(errors, [])
        self.assertEqual(len(outcomes), 2)
        self.assertCountEqual([result.replayed for result in outcomes], [False, True])
        self.assertEqual(outcomes[0].character_id, "101")
        self.assertEqual(outcomes[1].character_id, "101")
        self.assertEqual(self.players.get("101").currency, 88)
        self.assertEqual(self.inventory.get("101").count("potion"), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts WHERE request_id=?",
                ("parallel-exact-buy",),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(self.service._shop.verify_integrity()["purchases"], 1)


    def test_committed_receipt_is_not_replayed_after_session_expiry(self):
        first = self.service.purchase(
            self.owner_token, 101, "expiry-replay-buy",
            0, 0, "potion-pack", 2,
        )
        self.assertFalse(first.replayed)
        self.assertEqual(first.player.currency, 76)
        self.assertEqual(first.inventory.count("potion"), 2)

        # A durable receipt must not bypass the current session authorization.
        self.now[0] = 3030.0
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.owner_token, 101, "expiry-replay-buy",
                0, 0, "potion-pack", 2,
            )

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.players.get("101").currency, 76)
        self.assertEqual(self.inventory.get("101").count("potion"), 2)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts "
                "WHERE request_id = ?",
                ("expiry-replay-buy",),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(self.service._shop.verify_integrity()["purchases"], 1)



    def test_revoked_session_cannot_replay_committed_receipt(self):
        first = self.service.purchase(
            self.owner_token, 101, "revoked-replay-buy",
            0, 0, "potion-pack", 1,
        )
        self.assertFalse(first.replayed)
        self.assertEqual(first.player.currency, 88)
        self.assertEqual(first.inventory.count("potion"), 1)

        self.assertTrue(self.service.sessions.revoke(self.owner_token))
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.owner_token, 101, "revoked-replay-buy",
                0, 0, "potion-pack", 1,
            )

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.players.get("101").currency, 88)
        self.assertEqual(self.inventory.get("101").count("potion"), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts WHERE request_id = ?",
                ("revoked-replay-buy",),
            ).fetchone()[0],
            1,
        )

    def test_revoked_receipt_replay_is_rejected_after_cross_connection_revoke(self):
        first = self.service.purchase(
            self.owner_token, 101, "cross-connection-revoke-buy",
            0, 0, "potion-pack", 1,
        )
        self.assertFalse(first.replayed)
        self.assertEqual(first.player.currency, 88)

        revoke_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(revoke_db.close)
        revoke_sessions = SqliteSessionStore(
            revoke_db, ttl_seconds=30, clock=lambda: self.now[0]
        )
        self.assertTrue(revoke_sessions.revoke(self.owner_token))
        self.assertFalse(revoke_db.in_transaction)

        with self.assertRaises(SessionError):
            self.service.purchase(
                self.owner_token, 101, "cross-connection-revoke-buy",
                0, 0, "potion-pack", 1,
            )

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.players.get("101").currency, 88)
        self.assertEqual(self.inventory.get("101").count("potion"), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts WHERE request_id = ?",
                ("cross-connection-revoke-buy",),
            ).fetchone()[0],
            1,
        )


    def test_rotated_session_can_replay_receipt_but_old_token_cannot(self):
        first = self.service.purchase(
            self.owner_token, 101, "rotated-session-replay-buy",
            0, 0, "potion-pack", 1,
        )
        self.assertFalse(first.replayed)
        self.assertEqual(first.player.currency, 88)
        self.assertEqual(first.inventory.count("potion"), 1)

        replacement_token = self.service.sessions.rotate(self.owner_token)

        # Rotation revokes the old bearer token. A durable receipt must not
        # make that old token valid again.
        with self.assertRaises(SessionError):
            self.service.purchase(
                self.owner_token, 101, "rotated-session-replay-buy",
                0, 0, "potion-pack", 1,
            )

        # The replacement token belongs to the same account and may retrieve
        # the exact committed result without applying the purchase twice.
        replay = self.service.purchase(
            replacement_token, 101, "rotated-session-replay-buy",
            0, 0, "potion-pack", 1,
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.player, first.player)
        self.assertEqual(replay.inventory, first.inventory)
        self.assertEqual(self.players.get("101").currency, 88)
        self.assertEqual(self.inventory.get("101").count("potion"), 1)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts WHERE request_id = ?",
                ("rotated-session-replay-buy",),
            ).fetchone()[0],
            1,
        )
        self.assertFalse(self.db.in_transaction)


    def test_purchase_total_overflow_fails_without_mutating_state(self):
        overflow_service = SqliteAuthorizedShopService(
            self.db,
            {"overflow-pack": ShopOffer(
                "overflow-pack", "overflow-item", 2**31 - 1
            )},
            max_purchase_quantity=5,
            ttl_seconds=30,
            clock=lambda: self.now[0],
        )

        with self.assertRaisesRegex(ShopStoreError, "total exceeds currency limit"):
            overflow_service.purchase(
                self.owner_token, 101, "overflow-total-buy",
                0, 0, "overflow-pack", 2,
            )

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.players.get("101").currency, 100)
        self.assertEqual(self.players.get("101").revision, 0)
        self.assertEqual(self.inventory.get("101").items, ())
        self.assertEqual(self.inventory.get("101").revision, 0)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts WHERE request_id=?",
                ("overflow-total-buy",),
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM player_state_mutations WHERE request_id LIKE 'shop-%'"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_mutations WHERE request_id LIKE 'shop-%'"
            ).fetchone()[0],
            0,
        )

if __name__ == "__main__":
    unittest.main()


    def test_integrity_audit_rejects_active_transaction_without_rolling_back_caller(self):
        purchase = self.service.purchase(
            self.owner_token, 101, "audit-transaction-buy",
            0, 0, "potion-pack", 1,
        )
        self.assertEqual(purchase.total, 12)

        self.db.execute(
            "CREATE TABLE caller_audit_probe (value TEXT NOT NULL)"
        )
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute(
            "INSERT INTO caller_audit_probe(value) VALUES (?)",
            ("caller-write",),
        )

        with self.assertRaisesRegex(
            ValueError, "connection must not have an active transaction"
        ):
            self.service._shop.verify_integrity()

        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT value FROM caller_audit_probe"
            ).fetchall(),
            [("caller-write",)],
        )
        self.db.commit()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT value FROM caller_audit_probe"
            ).fetchall(),
            [("caller-write",)],
        )
        self.assertEqual(self.service._shop.verify_integrity()["purchases"], 1)
