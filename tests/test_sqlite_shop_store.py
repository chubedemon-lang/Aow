"""Regression tests for atomic durable synthetic shop purchases."""
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from server.sqlite_inventory_store import SqliteInventoryStore
from server.sqlite_player_state_store import SqlitePlayerStateStore
from server.sqlite_shop_store import (
    ShopInsufficientFunds,
    ShopOffer,
    ShopOfferNotFound,
    ShopOperationConflict,
    ShopRevisionConflict,
    ShopStoreError,
    SqliteShopStore,
)


class HostileString(str):
    """A string subclass whose Python-level validation hooks must not run."""

    @staticmethod
    def _blocked(*_args, **_kwargs):
        raise AssertionError("string subclass hook was executed")

    __len__ = _blocked
    __bool__ = _blocked
    __eq__ = _blocked
    strip = _blocked
    encode = _blocked


class HostileOffers(dict):
    """A catalog mapping whose overridden items() hook must not run."""

    items_calls = 0

    def items(self):
        type(self).items_calls += 1
        raise AssertionError("offers subclass items hook was executed")


class HostileShopOffer(ShopOffer):
    """An offer subclass whose fields must not be read during validation."""

    def __getattribute__(self, name):
        if name in {"offer_id", "item_id", "unit_price"}:
            raise AssertionError("offer subclass field hook was executed")
        return super().__getattribute__(name)


class HostileConnection(sqlite3.Connection):
    """A SQLite connection subclass whose execute override must not run."""

    execute_calls = 0

    def execute(self, *args, **kwargs):
        type(self).execute_calls += 1
        raise AssertionError("connection subclass execute hook was executed")


class SqliteShopStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "shop.sqlite3")
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(self.db.close)
        self.players = SqlitePlayerStateStore(self.db)
        self.inventory = SqliteInventoryStore(self.db)
        self.players.create("hero", level=3, experience=17, currency=100)
        self.inventory.create("hero", capacity=1, max_stack=5)
        self.offers = {
            "potion-pack": ShopOffer("potion-pack", "potion", 12),
            "rare-token": ShopOffer("rare-token", "token", 40),
        }
        self.shop = SqliteShopStore(self.db, self.offers, max_purchase_quantity=5)

    def _assert_corrupt_purchase_rejected_without_mutation(
        self, request_id, expected_inventory_revision=0
    ):
        before_player = self.db.execute(
            """SELECT level, experience, currency, revision
               FROM player_state_snapshots WHERE character_id='hero'"""
        ).fetchone()
        before_inventory = self.db.execute(
            """SELECT capacity, max_stack, revision
               FROM inventory_snapshots WHERE character_id='hero'"""
        ).fetchone()
        before_items = self.db.execute(
            """SELECT item_id, quantity FROM inventory_items
               WHERE character_id='hero' ORDER BY item_id"""
        ).fetchall()
        with self.assertRaises(ShopStoreError):
            self.shop.purchase(
                "hero", request_id, 0, expected_inventory_revision,
                "potion-pack", 1,
            )
        self.assertEqual(
            self.db.execute(
                """SELECT level, experience, currency, revision
                   FROM player_state_snapshots WHERE character_id='hero'"""
            ).fetchone(),
            before_player,
        )
        self.assertEqual(
            self.db.execute(
                """SELECT capacity, max_stack, revision
                   FROM inventory_snapshots WHERE character_id='hero'"""
            ).fetchone(),
            before_inventory,
        )
        self.assertEqual(
            self.db.execute(
                """SELECT item_id, quantity FROM inventory_items
                   WHERE character_id='hero' ORDER BY item_id"""
            ).fetchall(),
            before_items,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            0,
        )

    def test_nested_purchase_success_keeps_caller_transaction_open(self):
        self.db.execute("CREATE TABLE caller_work (value TEXT NOT NULL)")
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("INSERT INTO caller_work(value) VALUES ('keep')")

        purchase = self.shop.purchase(
            "hero", "nested-success", 0, 0, "potion-pack", 2
        )

        self.assertFalse(purchase.replayed)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(purchase.total, 24)
        self.assertEqual(purchase.player.currency, 76)
        self.assertEqual(purchase.inventory.count("potion"), 2)
        self.db.commit()

        self.assertEqual(
            self.db.execute("SELECT value FROM caller_work").fetchall(),
            [("keep",)],
        )
        self.assertEqual(self.shop.verify_integrity()["purchases"], 1)
        self.assertFalse(self.db.in_transaction)

    def test_nested_purchase_failure_rolls_back_only_its_savepoint(self):
        self.db.execute("CREATE TABLE caller_work (value TEXT NOT NULL)")
        self.db.execute("CREATE TRIGGER reject_shop_inventory_receipt "
                        "BEFORE INSERT ON inventory_mutations "
                        "WHEN NEW.request_id LIKE 'shop-%' "
                        "BEGIN SELECT RAISE(ABORT, 'injected shop receipt failure'); END")

        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("INSERT INTO caller_work(value) VALUES ('keep')")
        with self.assertRaisesRegex(sqlite3.IntegrityError,
                                    "injected shop receipt failure"):
            self.shop.purchase(
                "hero", "nested-failure", 0, 0, "potion-pack", 2
            )

        self.assertTrue(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT currency, revision FROM player_state_snapshots "
                "WHERE character_id='hero'"
            ).fetchone(),
            (100, 0),
        )
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(self.inventory.get("hero").revision, 0)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM shop_purchase_receipts").fetchone()[0],
            0,
        )
        self.db.commit()

        self.assertEqual(
            self.db.execute("SELECT value FROM caller_work").fetchall(),
            [("keep",)],
        )
        self.db.execute("DROP TRIGGER reject_shop_inventory_receipt")
        self.assertEqual(self.shop.verify_integrity()["purchases"], 0)
        self.assertFalse(self.db.in_transaction)

    def test_purchase_rejects_real_player_snapshot_without_coercion(self):
        self.db.execute(
            "UPDATE player_state_snapshots SET level=3.5 WHERE character_id='hero'"
        )
        self._assert_corrupt_purchase_rejected_without_mutation("bad-player-real")

    def test_purchase_rejects_real_inventory_header_without_coercion(self):
        self.db.execute(
            "UPDATE inventory_snapshots SET capacity=1.5 WHERE character_id='hero'"
        )
        self._assert_corrupt_purchase_rejected_without_mutation("bad-inventory-real")

    def test_purchase_rejects_real_inventory_quantity_without_coercion(self):
        self.inventory.apply("hero", "seed-corrupt-item", 0, [("herb", 1)])
        self.db.execute(
            "UPDATE inventory_items SET quantity=1.5 "
            "WHERE character_id='hero' AND item_id='herb'"
        )
        self._assert_corrupt_purchase_rejected_without_mutation(
            "bad-item-real", expected_inventory_revision=1
        )

    def test_purchase_rejects_blob_inventory_item_id_without_string_coercion(self):
        self.db.execute(
            "INSERT INTO inventory_items(character_id, item_id, quantity) "
            "VALUES (?, ?, ?)",
            ("hero", sqlite3.Binary(b"herb"), 1),
        )
        self._assert_corrupt_purchase_rejected_without_mutation("bad-item-blob")

    def test_purchase_debits_and_grants_in_one_revision_step(self):
        result = self.shop.purchase("hero", "buy-1", 0, 0, "potion-pack", 2)
        self.assertFalse(result.replayed)
        self.assertEqual(result.total, 24)
        self.assertEqual(result.player.currency, 76)
        self.assertEqual(result.player.revision, 1)
        self.assertEqual(result.inventory.count("potion"), 2)
        self.assertEqual(result.inventory.revision, 1)
        self.assertEqual(self.players.get("hero"), result.player)
        self.assertEqual(self.inventory.get("hero"), result.inventory)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM shop_purchase_receipts").fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM player_state_mutations").fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            1,
        )

    def test_insufficient_funds_changes_neither_store(self):
        self.players.apply("hero", "empty-wallet", 0, currency_delta=-95)
        before_player = self.players.get("hero")
        before_inventory = self.inventory.get("hero")
        with self.assertRaises(ShopInsufficientFunds):
            self.shop.purchase("hero", "too-expensive", 1, 0, "rare-token", 1)
        self.assertEqual(self.players.get("hero"), before_player)
        self.assertEqual(self.inventory.get("hero"), before_inventory)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM shop_purchase_receipts").fetchone()[0],
            0,
        )

    def test_stack_limit_failure_does_not_debit(self):
        self.shop.purchase("hero", "first", 0, 0, "potion-pack", 4)
        before_player = self.players.get("hero")
        before_inventory = self.inventory.get("hero")
        with self.assertRaises(ShopStoreError):
            self.shop.purchase(
                "hero", "stack-overflow", before_player.revision,
                before_inventory.revision, "potion-pack", 2,
            )
        self.assertEqual(self.players.get("hero"), before_player)
        self.assertEqual(self.inventory.get("hero"), before_inventory)

    def test_slot_limit_failure_does_not_debit(self):
        self.shop.purchase("hero", "first", 0, 0, "potion-pack", 1)
        before_player = self.players.get("hero")
        before_inventory = self.inventory.get("hero")
        with self.assertRaises(ShopStoreError):
            self.shop.purchase(
                "hero", "second-slot", before_player.revision,
                before_inventory.revision, "rare-token", 1,
            )
        self.assertEqual(self.players.get("hero"), before_player)
        self.assertEqual(self.inventory.get("hero"), before_inventory)

    def test_stale_player_or_inventory_revision_is_rejected(self):
        self.players.apply("hero", "external-player-change", 0, experience_delta=1)
        with self.assertRaises(ShopRevisionConflict):
            self.shop.purchase("hero", "stale-player", 0, 0, "potion-pack")
        self.inventory.apply("hero", "external-inventory-change", 0, [("herb", 1)])
        with self.assertRaises(ShopRevisionConflict):
            self.shop.purchase("hero", "stale-inventory", 1, 0, "potion-pack")
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.inventory.get("hero").count("herb"), 1)

    def test_exact_retry_returns_original_result_after_later_mutations(self):
        first = self.shop.purchase("hero", "stable-request", 0, 0, "potion-pack", 1)
        self.players.apply("hero", "later-player-change", 1, currency_delta=5)
        self.inventory.apply("hero", "later-inventory-change", 1, [("potion", 1)])
        replay = self.shop.purchase("hero", "stable-request", 0, 0, "potion-pack", 1)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.player, first.player)
        self.assertEqual(replay.inventory, first.inventory)
        self.assertEqual(self.players.get("hero").currency, 93)
        self.assertEqual(self.inventory.get("hero").count("potion"), 2)

    def test_retry_survives_offer_removal_and_repricing(self):
        original = self.shop.purchase("hero", "catalog-change", 0, 0, "potion-pack", 1)
        changed_catalog = {
            "potion-pack": ShopOffer("potion-pack", "potion", 99),
        }
        changed_shop = SqliteShopStore(self.db, changed_catalog)
        replay = changed_shop.purchase("hero", "catalog-change", 0, 0, "potion-pack", 1)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.total, original.total)
        self.assertEqual(replay.player, original.player)
        removed_catalog_shop = SqliteShopStore(
            self.db, {"rare-token": self.offers["rare-token"]}
        )
        removed_replay = removed_catalog_shop.purchase(
            "hero", "catalog-change", 0, 0, "potion-pack", 1
        )
        self.assertTrue(removed_replay.replayed)
        self.assertEqual(removed_replay, replay)

    def test_request_id_cannot_be_reused_for_another_purchase(self):
        self.shop.purchase("hero", "same-key", 0, 0, "potion-pack", 1)
        with self.assertRaises(ShopOperationConflict):
            self.shop.purchase("hero", "same-key", 0, 0, "potion-pack", 2)
        with self.assertRaises(ShopOperationConflict):
            self.shop.purchase("hero", "same-key", 0, 0, "rare-token", 1)
        self.assertEqual(self.players.get("hero").currency, 88)
        self.assertEqual(self.inventory.get("hero").count("potion"), 1)

    def test_receipt_and_replay_survive_database_reopen(self):
        expected = self.shop.purchase("hero", "persisted", 0, 0, "potion-pack", 2)
        self.db.close()
        reopened = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(reopened.close)
        shop = SqliteShopStore(reopened, self.offers)
        replay = shop.purchase("hero", "persisted", 0, 0, "potion-pack", 2)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.player, expected.player)
        self.assertEqual(replay.inventory, expected.inventory)

    def test_failure_to_write_receipt_rolls_back_debit_and_grant(self):
        self.db.execute(
            """CREATE TRIGGER reject_shop_receipt
               BEFORE INSERT ON shop_purchase_receipts
               BEGIN SELECT RAISE(ABORT, 'receipt storage unavailable'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.shop.purchase("hero", "rollback", 0, 0, "potion-pack", 2)
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.players.get("hero").revision, 0)
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(self.inventory.get("hero").revision, 0)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM player_state_mutations").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            0,
        )

    def test_concurrent_identical_requests_commit_exactly_once(self):
        count = 8
        barrier = threading.Barrier(count)

        def buy_once(_):
            connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            try:
                shop = SqliteShopStore(connection, self.offers)
                barrier.wait(timeout=10)
                return shop.purchase("hero", "concurrent", 0, 0, "potion-pack", 2)
            finally:
                connection.close()

        with ThreadPoolExecutor(max_workers=count) as pool:
            results = list(pool.map(buy_once, range(count)))
        self.assertEqual(sum(not result.replayed for result in results), 1)
        self.assertEqual(sum(result.replayed for result in results), count - 1)
        self.assertTrue(all(result.player == results[0].player for result in results))
        self.assertEqual(self.players.get("hero").currency, 76)
        self.assertEqual(self.inventory.get("hero").count("potion"), 2)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM shop_purchase_receipts").fetchone()[0],
            1,
        )

    def test_invalid_request_inputs_do_not_mutate_state(self):
        cases = [
            ("", 0, 0, "potion-pack", 1),
            ("bad", True, 0, "potion-pack", 1),
            ("bad", 0, -1, "potion-pack", 1),
            ("bad", 0, 0, "potion-pack", True),
            ("bad", 0, 0, "", 1),
            ("bad", 0, 0, "potion-pack", 6),
        ]
        for request_id, player_rev, inventory_rev, offer_id, quantity in cases:
            with self.subTest(request_id=request_id, quantity=quantity):
                with self.assertRaises(ShopStoreError):
                    self.shop.purchase(
                        "hero", request_id, player_rev, inventory_rev,
                        offer_id, quantity,
                    )
        with self.assertRaises(ShopOfferNotFound):
            self.shop.purchase("hero", "unknown", 0, 0, "missing")
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM shop_purchase_receipts").fetchone()[0],
            0,
        )

    def test_offer_and_store_configuration_are_validated(self):
        for offer in (
            ShopOffer("ok", "potion", 1),
        ):
            self.assertEqual(offer.offer_id, "ok")
        for args in (
            ("", "potion", 1),
            ("bad id", "potion", 1),
            ("ok", "bad id", 1),
            ("ok", "potion", True),
            ("ok", "potion", 0),
        ):
            with self.subTest(args=args), self.assertRaises(ShopStoreError):
                ShopOffer(*args)
        with self.assertRaises(ShopStoreError):
            SqliteShopStore(self.db, {"wrong-key": ShopOffer("right-id", "potion", 1)})
        with self.assertRaises(ShopStoreError):
            SqliteShopStore(self.db, self.offers, max_purchase_quantity=0)

    def test_player_and_inventory_are_isolated_by_character(self):
        self.players.create("other", currency=50)
        self.inventory.create("other")
        result = self.shop.purchase("other", "other-buy", 0, 0, "potion-pack", 1)
        self.assertEqual(result.player.currency, 38)
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.inventory.get("hero").items, ())



    def test_replay_rejects_duplicate_json_keys(self):
        self.shop.purchase("hero", "tampered-duplicate", 0, 0, "potion-pack", 1)
        self.db.execute(
            "UPDATE shop_purchase_receipts SET result_json=? WHERE request_id=?",
            ('{"character_id":"hero","character_id":"hero",'
             '"offer_id":"potion-pack","quantity":1,"total":12,'
             '"player":{"level":3,"experience":17,"currency":88,"revision":1},'
             '"inventory":{"capacity":1,"max_stack":5,"revision":1,'
             '"items":[["potion",1]]}}', "tampered-duplicate"),
        )
        with self.assertRaisesRegex(ShopStoreError, "duplicate JSON key"):
            self.shop.purchase("hero", "tampered-duplicate", 0, 0, "potion-pack", 1)

    def test_replay_rejects_receipt_for_another_character(self):
        self.shop.purchase("hero", "tampered-owner", 0, 0, "potion-pack", 1)
        self.db.execute(
            "UPDATE shop_purchase_receipts SET result_json=? WHERE request_id=?",
            ('{"character_id":"other","offer_id":"potion-pack","quantity":1,'
             '"total":12,"player":{"level":3,"experience":17,"currency":88,'
             '"revision":1},"inventory":{"capacity":1,"max_stack":5,'
             '"revision":1,"items":[["potion",1]]}}', "tampered-owner"),
        )
        with self.assertRaisesRegex(ShopStoreError, "identity or amount"):
            self.shop.purchase("hero", "tampered-owner", 0, 0, "potion-pack", 1)

    def test_replay_rejects_boolean_quantity_and_nonfinite_total(self):
        cases = (
            ('{"character_id":"hero","offer_id":"potion-pack","quantity":true,'
             '"total":12,"player":{"level":3,"experience":17,"currency":88,'
             '"revision":1},"inventory":{"capacity":1,"max_stack":5,'
             '"revision":1,"items":[["potion",1]]}}', "boolean quantity"),
            ('{"character_id":"hero","offer_id":"potion-pack","quantity":1,'
             '"total":NaN,"player":{"level":3,"experience":17,"currency":88,'
             '"revision":1},"inventory":{"capacity":1,"max_stack":5,'
             '"revision":1,"items":[["potion",1]]}}', "non-finite total"),
        )
        for index, (raw, label) in enumerate(cases):
            with self.subTest(case=label):
                request_id = "tampered-number-" + str(index)
                character_id = "hero-" + str(index)
                self.players.create(character_id, level=3, experience=17, currency=100)
                self.inventory.create(character_id, capacity=1, max_stack=5)
                self.shop.purchase(character_id, request_id, 0, 0, "potion-pack", 1)
                raw = raw.replace('"hero"', '"' + character_id + '"')
                self.db.execute(
                    "UPDATE shop_purchase_receipts SET result_json=? WHERE request_id=?",
                    (raw, request_id),
                )
                with self.assertRaises(ShopStoreError):
                    self.shop.purchase(character_id, request_id, 0, 0, "potion-pack", 1)

    def test_replay_rejects_result_revision_column_mismatch(self):
        self.shop.purchase("hero", "tampered-revision", 0, 0, "potion-pack", 1)
        self.db.execute(
            "UPDATE shop_purchase_receipts SET player_revision=2 WHERE request_id=?",
            ("tampered-revision",),
        )
        with self.assertRaisesRegex(ShopStoreError, "revision columns"):
            self.shop.purchase("hero", "tampered-revision", 0, 0, "potion-pack", 1)

    def test_replay_rejects_corrupt_nested_inventory_snapshot(self):
        self.shop.purchase("hero", "tampered-inventory", 0, 0, "potion-pack", 1)
        self.db.execute(
            "UPDATE shop_purchase_receipts SET result_json=? WHERE request_id=?",
            ('{"character_id":"hero","offer_id":"potion-pack","quantity":1,'
             '"total":12,"player":{"level":3,"experience":17,"currency":88,'
             '"revision":1},"inventory":{"capacity":1,"max_stack":5,'
             '"revision":1,"items":[["potion",true]]}}', "tampered-inventory"),
        )
        with self.assertRaisesRegex(ShopStoreError, "inventory receipt"):
            self.shop.purchase("hero", "tampered-inventory", 0, 0, "potion-pack", 1)


    def test_shop_offer_rejects_string_subclasses_before_regex_validation(self):
        with self.assertRaisesRegex(ShopStoreError, "invalid offer identifier"):
            ShopOffer(HostileString("potion-pack"), "potion", 1)
        with self.assertRaisesRegex(ShopStoreError, "invalid item identifier"):
            ShopOffer("potion-pack", HostileString("potion"), 1)

    def test_store_rejects_hostile_catalog_mapping_before_items_hook(self):
        HostileOffers.items_calls = 0
        offers = HostileOffers(self.offers)
        with self.assertRaisesRegex(ShopStoreError, "offer keys"):
            SqliteShopStore(self.db, offers)
        self.assertEqual(HostileOffers.items_calls, 0)

    def test_store_rejects_offer_subclass_before_reading_fields(self):
        offer = object.__new__(HostileShopOffer)
        object.__setattr__(offer, "offer_id", "potion-pack")
        object.__setattr__(offer, "item_id", "potion")
        object.__setattr__(offer, "unit_price", 12)
        with self.assertRaisesRegex(ShopStoreError, "offer keys"):
            SqliteShopStore(self.db, {"potion-pack": offer})

    def test_store_rejects_connection_subclass_before_execute_hook(self):
        HostileConnection.execute_calls = 0
        connection = sqlite3.connect(
            ":memory:", isolation_level=None, factory=HostileConnection
        )
        self.addCleanup(connection.close)
        with self.assertRaisesRegex(TypeError, "sqlite connection required"):
            SqliteShopStore(connection, {})
        self.assertEqual(HostileConnection.execute_calls, 0)

    def test_shop_identifiers_reject_string_subclasses_before_hooks(self):
        with self.assertRaisesRegex(ShopStoreError, "invalid character identifier"):
            SqliteShopStore._character_id(HostileString("hero"))
        with self.assertRaisesRegex(ShopStoreError, "invalid request identifier"):
            SqliteShopStore._request_id(HostileString("request-1"))
        with self.assertRaisesRegex(ShopStoreError, "invalid offer identifier"):
            self.shop.purchase(
                "hero", "valid-request", 0, 0, HostileString("potion-pack"), 1
            )
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.inventory.get("hero").items, ())


    def _assert_bad_shop_schema_has_no_dependency_side_effects(self, ddl):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(ddl)
        with self.assertRaises(ShopStoreError):
            SqliteShopStore(connection, {})
        objects = {
            row[0] for row in connection.execute(
                """SELECT name FROM sqlite_master
                   WHERE type IN ('table', 'view')"""
            )
        }
        self.assertEqual(objects, {"shop_purchase_receipts"})

    def test_store_rejects_wrong_receipt_column_type_before_dependencies(self):
        self._assert_bad_shop_schema_has_no_dependency_side_effects(
            """CREATE TABLE shop_purchase_receipts (
                request_id BLOB PRIMARY KEY,
                character_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                result_json TEXT NOT NULL,
                player_revision INTEGER NOT NULL,
                inventory_revision INTEGER NOT NULL
            )"""
        )

    def test_store_rejects_receipt_table_without_request_primary_key(self):
        self._assert_bad_shop_schema_has_no_dependency_side_effects(
            """CREATE TABLE shop_purchase_receipts (
                request_id TEXT,
                character_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                result_json TEXT NOT NULL,
                player_revision INTEGER NOT NULL,
                inventory_revision INTEGER NOT NULL
            )"""
        )

    def test_store_rejects_receipt_view_before_dependencies(self):
        self._assert_bad_shop_schema_has_no_dependency_side_effects(
            """CREATE VIEW shop_purchase_receipts AS
               SELECT 'request' AS request_id,
                      'character' AS character_id,
                      '[]' AS payload_json,
                      '{}' AS result_json,
                      1 AS player_revision,
                      1 AS inventory_revision"""
        )

    def _assert_shop_trigger_rejected_without_dependency_side_effects(self, *, temporary):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(
            """CREATE TABLE shop_purchase_receipts (
                request_id TEXT PRIMARY KEY CHECK(length(request_id) BETWEEN 1 AND 128),
                character_id TEXT NOT NULL CHECK(length(character_id) BETWEEN 1 AND 128),
                payload_json TEXT NOT NULL,
                result_json TEXT NOT NULL,
                player_revision INTEGER NOT NULL CHECK(player_revision > 0),
                inventory_revision INTEGER NOT NULL CHECK(inventory_revision > 0)
            )"""
        )
        connection.execute("CREATE TABLE trigger_side_effects (value INTEGER)")
        prefix = "CREATE TEMP TRIGGER" if temporary else "CREATE TRIGGER"
        connection.execute(
            prefix + """ reject_shop_receipt BEFORE INSERT ON shop_purchase_receipts
                BEGIN INSERT INTO trigger_side_effects VALUES (1); END"""
        )
        with self.assertRaisesRegex(ShopStoreError, "unexpected shop receipt trigger"):
            SqliteShopStore(connection, {})
        self.assertEqual(
            connection.execute("SELECT count(*) FROM trigger_side_effects").fetchone()[0],
            0,
        )
        catalog = "sqlite_temp_master" if temporary else "sqlite_master"
        self.assertEqual(
            connection.execute(
                "SELECT count(*) FROM " + catalog +
                " WHERE type='trigger' AND tbl_name='shop_purchase_receipts'"
            ).fetchone()[0],
            1,
        )
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        self.assertEqual(tables, {"shop_purchase_receipts", "trigger_side_effects"})
        self.assertFalse(connection.in_transaction)

    def test_store_rejects_persistent_receipt_trigger_before_dependencies(self):
        self._assert_shop_trigger_rejected_without_dependency_side_effects(
            temporary=False
        )

    def test_store_rejects_temporary_receipt_trigger_before_dependencies(self):
        self._assert_shop_trigger_rejected_without_dependency_side_effects(
            temporary=True
        )


    def test_inventory_grant_failure_rolls_back_prior_currency_debit(self):
        self.db.execute(
            """CREATE TRIGGER reject_inventory_grant
               BEFORE INSERT ON inventory_items
               BEGIN SELECT RAISE(ABORT, 'inventory grant unavailable'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.shop.purchase("hero", "grant-failure", 0, 0, "potion-pack", 2)
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.players.get("hero").revision, 0)
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(self.inventory.get("hero").revision, 0)
        for table in (
            "player_state_mutations", "inventory_mutations",
            "shop_purchase_receipts",
        ):
            self.assertEqual(
                self.db.execute("SELECT count(*) FROM " + table).fetchone()[0],
                0,
            )
        self.assertFalse(self.db.in_transaction)

    def test_inventory_ledger_failure_rolls_back_grant_and_currency_debit(self):
        self.db.execute(
            """CREATE TRIGGER reject_inventory_ledger
               BEFORE INSERT ON inventory_mutations
               BEGIN SELECT RAISE(ABORT, 'inventory ledger unavailable'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.shop.purchase("hero", "ledger-failure", 0, 0, "potion-pack", 2)
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.players.get("hero").revision, 0)
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(self.inventory.get("hero").revision, 0)
        for table in (
            "player_state_mutations", "inventory_mutations",
            "shop_purchase_receipts",
        ):
            self.assertEqual(
                self.db.execute("SELECT count(*) FROM " + table).fetchone()[0],
                0,
            )
        self.assertFalse(self.db.in_transaction)


    def test_purchase_receipt_failure_rolls_back_debit_and_inventory_grant(self):
        self.db.execute(
            """CREATE TRIGGER reject_purchase_receipt
               BEFORE INSERT ON shop_purchase_receipts
               BEGIN SELECT RAISE(ABORT, 'purchase receipt unavailable'); END"""
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.shop.purchase("hero", "receipt-failure", 0, 0, "potion-pack", 2)
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.players.get("hero").revision, 0)
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(self.inventory.get("hero").revision, 0)
        for table in (
            "player_state_mutations", "inventory_mutations",
            "shop_purchase_receipts",
        ):
            self.assertEqual(
                self.db.execute("SELECT count(*) FROM " + table).fetchone()[0],
                0,
            )
        self.assertFalse(self.db.in_transaction)


    def test_request_id_payload_conflict_survives_database_reopen(self):
        self.shop.purchase("hero", "durable-conflict", 0, 0, "potion-pack", 1)
        self.db.close()

        reopened = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.addCleanup(reopened.close)
        players = SqlitePlayerStateStore(reopened)
        inventory = SqliteInventoryStore(reopened)
        changed_catalog = {
            "potion-pack": ShopOffer("potion-pack", "potion", 99),
            "rare-token": ShopOffer("rare-token", "token", 40),
        }
        shop = SqliteShopStore(reopened, changed_catalog)

        with self.assertRaises(ShopOperationConflict):
            shop.purchase("hero", "durable-conflict", 0, 0, "potion-pack", 2)

        self.assertEqual(players.get("hero").currency, 88)
        self.assertEqual(players.get("hero").revision, 1)
        self.assertEqual(inventory.get("hero").count("potion"), 1)
        self.assertEqual(inventory.get("hero").revision, 1)
        self.assertEqual(
            reopened.execute("SELECT count(*) FROM shop_purchase_receipts").fetchone()[0],
            1,
        )

        replay = shop.purchase(
            "hero", "durable-conflict", 0, 0, "potion-pack", 1
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.total, 12)
        self.assertEqual(players.get("hero").currency, 88)
        self.assertEqual(inventory.get("hero").count("potion"), 1)


    def test_nested_purchase_preserves_caller_savepoint_with_same_name(self):
        self.db.execute("CREATE TABLE caller_work (value TEXT NOT NULL)")
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("SAVEPOINT shop_purchase_operation")
        self.db.execute("INSERT INTO caller_work(value) VALUES ('temporary')")

        purchase = self.shop.purchase(
            "hero", "same-savepoint-name", 0, 0, "potion-pack", 1
        )

        self.assertFalse(purchase.replayed)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(purchase.player.currency, 88)
        self.assertEqual(self.inventory.get("hero").count("potion"), 1)

        # Releasing the shop's inner savepoint must not release the caller's
        # same-named outer savepoint. Rolling the caller savepoint back should
        # undo both its own work and the still-uncommitted shop purchase.
        self.db.execute("ROLLBACK TO SAVEPOINT shop_purchase_operation")
        self.db.execute("RELEASE SAVEPOINT shop_purchase_operation")

        self.assertEqual(
            self.db.execute("SELECT value FROM caller_work").fetchall(), []
        )
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM shop_purchase_receipts").fetchone()[0],
            0,
        )
        # Releasing a savepoint does not end the caller's outer transaction.
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertFalse(self.db.in_transaction)


if __name__ == "__main__":
    unittest.main()


    def test_successful_purchase_is_rolled_back_with_caller_transaction(self):
        self.db.execute("CREATE TABLE caller_work (value TEXT NOT NULL)")
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("INSERT INTO caller_work(value) VALUES ('discard')")

        purchase = self.shop.purchase(
            "hero", "caller-rollback", 0, 0, "potion-pack", 2
        )

        self.assertFalse(purchase.replayed)
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(purchase.player.currency, 76)
        self.assertEqual(purchase.inventory.count("potion"), 2)

        # The shop joins the caller transaction: its debit, grant, mutation
        # ledgers and receipt must all follow the caller's final rollback.
        self.db.rollback()

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.players.get("hero").currency, 100)
        self.assertEqual(self.players.get("hero").revision, 0)
        self.assertEqual(self.inventory.get("hero").items, ())
        self.assertEqual(self.inventory.get("hero").revision, 0)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts "
                "WHERE request_id = ?",
                ("caller-rollback",),
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM player_state_mutations").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM caller_work").fetchone()[0],
            0,
        )
        self.assertEqual(self.shop.verify_integrity()["purchases"], 0)
