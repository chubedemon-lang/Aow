"""Synthetic cross-service lifecycle integration; not an AOW wire test."""
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from server.combat import Battle, Fighter
from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore
from server.sqlite_map_position_store import (
    MapPositionNotFound,
    MapPositionOperationConflict,
    MapPositionRevisionConflict,
)
from server.sqlite_player_state_store import PlayerNotFound
from server.sqlite_inventory_store import InventoryNotFound
from server.sqlite_authorized_combat_service import SqliteAuthorizedCombatService
from server.sqlite_account_auth_service import SqliteAccountAuthService
from server.sqlite_authorized_character_service import SqliteAuthorizedCharacterService
from server.sqlite_authorized_inventory_service import SqliteAuthorizedInventoryService
from server.sqlite_authorized_player_state_service import SqliteAuthorizedPlayerStateService
from server.sqlite_authorized_map_service import SqliteAuthorizedMapService
from server.sqlite_authorized_player_bootstrap_service import (
    SqliteAuthorizedPlayerBootstrapService,
)
from server.sqlite_authorized_shop_service import SqliteAuthorizedShopService
from server.sqlite_shop_store import ShopOffer
from server.sqlite_authorized_quest_inventory_award_service import (
    SqliteAuthorizedQuestInventoryAwardService,
)


ALICE_PASSWORD = "correct horse battery staple"
BOB_PASSWORD = "another correct horse battery staple"


class AuthorizedSyntheticVerticalSliceTests(unittest.TestCase):
    """Exercise shared durable sessions across the existing local domain services."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = os.path.join(self.temp.name, "vertical-slice.sqlite3")
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(
            """CREATE TABLE accounts (
                   id INTEGER PRIMARY KEY,
                   username TEXT NOT NULL UNIQUE
               );
               CREATE TABLE characters (
                   id INTEGER PRIMARY KEY,
                   account_id INTEGER NOT NULL UNIQUE,
                   name TEXT NOT NULL,
                   map_id TEXT NOT NULL,
                   x INTEGER NOT NULL,
                   y INTEGER NOT NULL,
                   FOREIGN KEY(account_id) REFERENCES accounts(id)
               );
               CREATE TABLE wallets (
                   character_id INTEGER PRIMARY KEY,
                   balance INTEGER NOT NULL CHECK(balance >= 0),
                   FOREIGN KEY(character_id) REFERENCES characters(id)
               );
               INSERT INTO accounts(id, username) VALUES (1, 'alice'), (2, 'bob');"""
        )
        self.now = [10_000.0]
        clock = lambda: self.now[0]
        self.auth = SqliteAccountAuthService(
            self.db, iterations=100_000, ttl_seconds=300, clock=clock
        )
        self.auth.enroll_password(1, ALICE_PASSWORD)
        self.auth.enroll_password(2, BOB_PASSWORD)
        self.alice = self.auth.authenticate_and_issue_session(
            "alice", ALICE_PASSWORD
        )
        self.bob = self.auth.authenticate_and_issue_session(
            "bob", BOB_PASSWORD
        )
        self.characters = SqliteAuthorizedCharacterService(
            self.db, default_map_id="synthetic_test_map",
            ttl_seconds=300, clock=clock,
        )
        self.maps = SqliteAuthorizedMapService(
            self.db, ttl_seconds=300, clock=clock
        )
        self.inventory = SqliteAuthorizedInventoryService(
            self.db, ttl_seconds=300, clock=clock
        )
        self.quest_awards = SqliteAuthorizedQuestInventoryAwardService(
            self.db, ttl_seconds=300, clock=clock
        )

    def test_authenticated_session_composes_character_map_inventory_and_quest(self):
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.assertEqual(bootstrap.character.map_id, "synthetic_test_map")
        self.assertEqual(bootstrap.map_position.revision, 0)

        entered = self.maps.enter(
            self.alice.token, character_id, "enter-1", 0, 7, 10, -4
        )
        self.assertEqual(
            (entered.snapshot.map_id, entered.snapshot.position.x,
             entered.snapshot.position.y, entered.snapshot.revision),
            (7, 10, -4, 1),
        )
        moved = self.maps.move(
            self.alice.token, character_id, "move-1", 1, 7, 12, -3
        )
        self.assertEqual(
            (moved.snapshot.position.x, moved.snapshot.position.y,
             moved.snapshot.revision),
            (12, -3, 2),
        )

        created_inventory = self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )
        self.assertEqual(created_inventory.revision, 0)
        seeded = self.inventory.apply(
            self.alice.token, character_id, "seed-1", 0, [("potion", 2)]
        )
        self.assertEqual(seeded.snapshot.count("potion"), 2)
        self.assertEqual(seeded.snapshot.revision, 1)

        award = self.quest_awards.grant_once(
            self.alice.token, character_id, "quest-7-award", 1, 7, "gem", 1
        )
        self.assertTrue(award.awarded)
        self.assertFalse(award.replayed)
        self.assertEqual(award.snapshot.count("gem"), 1)
        self.assertEqual(award.snapshot.count("potion"), 2)
        self.assertEqual(award.snapshot.revision, 2)

        replay = self.quest_awards.grant_once(
            self.alice.token, character_id, "quest-7-award", 1, 7, "gem", 1
        )
        self.assertFalse(replay.awarded)
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, award.snapshot)
        self.assertEqual(
            self.inventory.get(self.alice.token, character_id), award.snapshot
        )

        # Compose the newer atomic bootstrap read model with the already
        # mutated character/map/inventory/quest services in this shared DB.
        player_bootstrap = SqliteAuthorizedPlayerBootstrapService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        snapshot = player_bootstrap.get_snapshot(
            self.alice.token, character_id
        )
        self.assertEqual(snapshot.character, bootstrap.character)
        self.assertEqual(snapshot.player_state, bootstrap.player_state)
        self.assertEqual(snapshot.map_position, moved.snapshot)
        self.assertEqual(snapshot.inventory, award.snapshot)
        self.assertEqual(snapshot.wallet_balance, 0)

    def test_shared_session_enforces_ownership_and_revocation_across_services(self):
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice"
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(self.alice.token, character_id)

        with self.assertRaises(SessionError):
            self.maps.get_position(self.bob.token, character_id)
        with self.assertRaises(SessionError):
            self.inventory.get(self.bob.token, character_id)

        self.assertTrue(self.auth.sessions.revoke(self.alice.token))
        with self.assertRaises(SessionError):
            self.maps.get_position(self.alice.token, character_id)
        with self.assertRaises(SessionError):
            self.inventory.get(self.alice.token, character_id)
        with self.assertRaises(SessionError):
            self.quest_awards.grant_once(
                self.alice.token, character_id, "revoked-award", 0, 8, "gem", 1
            )

        renewed = self.auth.authenticate_and_issue_session(
            "alice", ALICE_PASSWORD
        )
        snapshot = self.inventory.get(renewed.token, character_id)
        self.assertEqual(snapshot.items, ())
        self.assertEqual(snapshot.revision, 0)


    def test_shop_and_combat_compose_with_the_same_authorized_session(self):
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )

        players = SqliteAuthorizedPlayerStateService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        funded = players.apply(
            self.alice.token, character_id, "fund-wallet", 0,
            currency_delta=20,
        )
        self.assertEqual(funded.snapshot.currency, 20)
        self.assertEqual(funded.snapshot.revision, 1)

        shop = SqliteAuthorizedShopService(
            self.db,
            {"potion-offer": ShopOffer("potion-offer", "potion", 3)},
            ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        purchase = shop.purchase(
            self.alice.token, character_id, "buy-potions", 1, 0,
            "potion-offer", quantity=2,
        )
        self.assertFalse(purchase.replayed)
        self.assertEqual(purchase.total, 6)
        self.assertEqual(purchase.player.currency, 14)
        self.assertEqual(purchase.player.revision, 2)
        self.assertEqual(purchase.inventory.count("potion"), 2)
        self.assertEqual(purchase.inventory.revision, 1)

        purchase_replay = shop.purchase(
            self.alice.token, character_id, "buy-potions", 1, 0,
            "potion-offer", quantity=2,
        )
        self.assertTrue(purchase_replay.replayed)
        self.assertEqual(purchase_replay.player, purchase.player)
        self.assertEqual(purchase_replay.inventory, purchase.inventory)

        combat = SqliteAuthorizedCombatService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        battle = Battle(
            Fighter(character_id, 20, 7, 2),
            Fighter(9001, 10, 3, 4),
            character_id,
        )
        created = combat.create(
            self.alice.token, character_id, "synthetic-battle", battle
        )
        self.assertEqual(created.revision, 0)

        turn = combat.attack(
            self.alice.token, character_id, "synthetic-battle",
            "player-turn-1", 0, character_id,
        )
        self.assertFalse(turn.replayed)
        self.assertEqual(turn.event.damage, 3)
        self.assertEqual(turn.event.target_hp, 7)
        self.assertEqual(turn.snapshot.revision, 1)

        turn_replay = combat.attack(
            self.alice.token, character_id, "synthetic-battle",
            "player-turn-1", 0, character_id,
        )
        self.assertTrue(turn_replay.replayed)
        self.assertEqual(turn_replay.event, turn.event)
        self.assertEqual(turn_replay.snapshot, turn.snapshot)

        with self.assertRaises(SessionError):
            shop.purchase(
                self.bob.token, character_id, "foreign-purchase", 2, 1,
                "potion-offer", quantity=1,
            )
        with self.assertRaises(SessionError):
            combat.get(self.bob.token, character_id, "synthetic-battle")

        self.assertTrue(self.auth.sessions.revoke(self.alice.token))
        with self.assertRaises(SessionError):
            shop.purchase(
                self.alice.token, character_id, "revoked-purchase", 2, 1,
                "potion-offer", quantity=1,
            )
        with self.assertRaises(SessionError):
            combat.attack(
                self.alice.token, character_id, "synthetic-battle",
                "revoked-turn", 1, 9001,
            )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM combat_mutations"
            ).fetchone()[0],
            1,
        )


    def test_expired_session_cannot_purchase_or_mutate_combat(self):
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )

        players = SqliteAuthorizedPlayerStateService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        funded = players.apply(
            self.alice.token, character_id, "fund-expiry-check", 0,
            currency_delta=20,
        )
        self.assertEqual(funded.snapshot.currency, 20)

        shop = SqliteAuthorizedShopService(
            self.db,
            {"potion-offer": ShopOffer("potion-offer", "potion", 3)},
            ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        combat = SqliteAuthorizedCombatService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        battle = Battle(
            Fighter(character_id, 20, 7, 2),
            Fighter(9001, 10, 3, 4),
            character_id,
        )
        combat.create(
            self.alice.token, character_id, "expiry-battle", battle
        )

        # Authentication issued a 300-second session at the original clock.
        self.now[0] += 301

        with self.assertRaises(SessionError):
            shop.purchase(
                self.alice.token, character_id, "expired-purchase", 0, 0,
                "potion-offer", quantity=1,
            )
        with self.assertRaises(SessionError):
            combat.attack(
                self.alice.token, character_id, "expiry-battle",
                "expired-turn", 0, character_id,
            )

        # Expired credentials must not leave purchase or combat mutation rows.
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM shop_purchase_receipts"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM combat_mutations"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT currency FROM player_state_snapshots WHERE character_id=?",
                (str(character_id),),
            ).fetchone(),
            (20,),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_items"
            ).fetchone()[0],
            0,
        )


    def test_map_inventory_and_quest_state_survive_database_reopen(self):
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.maps.enter(
            self.alice.token, character_id, "restart-enter", 0, 7, 10, -4
        )
        moved = self.maps.move(
            self.alice.token, character_id, "restart-move", 1, 7, 12, -3
        )
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )
        self.inventory.apply(
            self.alice.token, character_id, "restart-seed", 0, [("potion", 2)]
        )
        award = self.quest_awards.grant_once(
            self.alice.token, character_id, "restart-quest-award",
            1, 7, "gem", 1,
        )
        self.assertEqual(award.snapshot.count("gem"), 1)
        self.assertEqual(award.snapshot.revision, 2)

        self.db.close()
        reopened = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(reopened.close)
        maps = SqliteAuthorizedMapService(
            reopened, ttl_seconds=300, clock=lambda: self.now[0]
        )
        inventory = SqliteAuthorizedInventoryService(
            reopened, ttl_seconds=300, clock=lambda: self.now[0]
        )
        quest_awards = SqliteAuthorizedQuestInventoryAwardService(
            reopened, ttl_seconds=300, clock=lambda: self.now[0]
        )
        player_bootstrap = SqliteAuthorizedPlayerBootstrapService(
            reopened, ttl_seconds=300, clock=lambda: self.now[0]
        )

        restored_position = maps.get_position(self.alice.token, character_id)
        restored_inventory = inventory.get(self.alice.token, character_id)
        replay = quest_awards.grant_once(
            self.alice.token, character_id, "restart-quest-award",
            1, 7, "gem", 1,
        )
        restored = player_bootstrap.get_snapshot(
            self.alice.token, character_id
        )

        self.assertEqual(restored_position, moved.snapshot)
        self.assertEqual(restored_inventory, award.snapshot)
        self.assertTrue(replay.replayed)
        self.assertFalse(replay.awarded)
        self.assertEqual(replay.snapshot, award.snapshot)
        self.assertEqual(restored.map_position, moved.snapshot)
        self.assertEqual(restored.inventory, award.snapshot)
        self.assertEqual(restored.character.character_id, character_id)
        self.assertEqual(
            reopened.execute(
                "SELECT count(*) FROM quest_inventory_awards"
            ).fetchone()[0],
            1,
        )


    def test_combat_victory_award_replays_once_after_database_reopen(self):
        """Synthetic victory and its quest item award remain independently durable."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )

        combat = SqliteAuthorizedCombatService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        battle = Battle(
            Fighter(character_id, 20, 7, 2),
            Fighter(9001, 3, 1, 0),
            character_id,
        )
        combat.create(
            self.alice.token, character_id, "victory-battle", battle
        )
        victory = combat.attack(
            self.alice.token, character_id, "victory-battle",
            "victory-turn", 0, character_id,
        )
        self.assertEqual(victory.event.winner_id, character_id)
        self.assertEqual(victory.event.target_hp, 0)
        self.assertEqual(victory.snapshot.revision, 1)

        award = self.quest_awards.grant_once(
            self.alice.token, character_id, "victory-battle-quest-award",
            0, 31, "synthetic-gem", 2,
        )
        self.assertTrue(award.awarded)
        self.assertFalse(award.replayed)
        self.assertEqual(award.snapshot.count("synthetic-gem"), 2)
        self.assertEqual(award.snapshot.revision, 1)

        self.db.close()
        reopened = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(reopened.close)
        combat_after_restart = SqliteAuthorizedCombatService(
            reopened, ttl_seconds=300, clock=lambda: self.now[0]
        )
        awards_after_restart = SqliteAuthorizedQuestInventoryAwardService(
            reopened, ttl_seconds=300, clock=lambda: self.now[0]
        )

        restored_battle = combat_after_restart.get(
            self.alice.token, character_id, "victory-battle"
        )
        replayed_victory = combat_after_restart.attack(
            self.alice.token, character_id, "victory-battle",
            "victory-turn", 0, character_id,
        )
        replayed_award = awards_after_restart.grant_once(
            self.alice.token, character_id, "victory-battle-quest-award",
            0, 31, "synthetic-gem", 2,
        )
        self.assertEqual(restored_battle, victory.snapshot)
        self.assertTrue(replayed_victory.replayed)
        self.assertEqual(replayed_victory.event, victory.event)
        self.assertEqual(replayed_victory.snapshot, victory.snapshot)
        self.assertTrue(replayed_award.replayed)
        self.assertFalse(replayed_award.awarded)
        self.assertEqual(replayed_award.snapshot, award.snapshot)
        self.assertEqual(
            reopened.execute("SELECT count(*) FROM combat_mutations").fetchone()[0],
            1,
        )
        self.assertEqual(
            reopened.execute("SELECT count(*) FROM quest_inventory_awards").fetchone()[0],
            1,
        )
        self.assertEqual(
            reopened.execute("SELECT count(*) FROM inventory_mutations").fetchone()[0],
            1,
        )
        self.assertFalse(reopened.in_transaction)


    def test_player_bootstrap_rejects_revoked_session_after_database_reopen(self):
        """A persisted player snapshot must not revive a revoked bearer session."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )
        before = SqliteAuthorizedPlayerBootstrapService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        ).get_snapshot(self.alice.token, character_id)
        self.assertEqual(before.character.character_id, character_id)

        self.assertTrue(self.auth.sessions.revoke(self.alice.token))
        self.db.close()
        reopened = sqlite3.connect(
            self.path, timeout=10, isolation_level=None, check_same_thread=False
        )
        self.addCleanup(reopened.close)
        restored_service = SqliteAuthorizedPlayerBootstrapService(
            reopened, ttl_seconds=300, clock=lambda: self.now[0]
        )

        with self.assertRaises(SessionError):
            restored_service.get_snapshot(self.alice.token, character_id)
        self.assertFalse(reopened.in_transaction)


    def test_player_bootstrap_fails_closed_when_wallet_snapshot_is_missing(self):
        """A partial player state must not be returned as a successful bootstrap."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )
        self.db.execute(
            "DELETE FROM wallets WHERE character_id = ?", (character_id,)
        )

        service = SqliteAuthorizedPlayerBootstrapService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        with self.assertRaisesRegex(SessionError, "wallet unavailable"):
            service.get_snapshot(self.alice.token, character_id)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM wallets WHERE character_id = ?",
                (character_id,),
            ).fetchone()[0],
            0,
        )
        # The failed read is non-mutating: the character and inventory remain.
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM characters WHERE id = ?", (character_id,)
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_snapshots WHERE character_id = ?",
                (character_id,),
            ).fetchone()[0],
            1,
        )


    def test_player_bootstrap_fails_closed_when_map_position_is_missing(self):
        """A character without its map snapshot cannot yield partial bootstrap."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )
        self.db.execute(
            "DELETE FROM map_position_snapshots WHERE character_id = ?",
            (character_id,),
        )

        service = SqliteAuthorizedPlayerBootstrapService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        with self.assertRaises(MapPositionNotFound):
            service.get_snapshot(self.alice.token, character_id)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_snapshots WHERE character_id = ?",
                (character_id,),
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM characters WHERE id = ?", (character_id,)
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_snapshots WHERE character_id = ?",
                (character_id,),
            ).fetchone()[0],
            1,
        )




    def test_player_bootstrap_fails_closed_when_player_state_is_missing(self):
        """A missing durable progression snapshot must not yield partial bootstrap."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )
        self.db.execute(
            "DELETE FROM player_state_snapshots WHERE character_id = ?",
            (str(character_id),),
        )

        service = SqliteAuthorizedPlayerBootstrapService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        with self.assertRaises(PlayerNotFound):
            service.get_snapshot(self.alice.token, character_id)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM player_state_snapshots WHERE character_id = ?",
                (str(character_id),),
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM characters WHERE id = ?",
                (character_id,),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_snapshots WHERE character_id = ?",
                (str(character_id),),
            ).fetchone()[0],
            1,
        )


    def test_player_bootstrap_fails_closed_when_inventory_is_missing(self):
        """A missing inventory must not be silently recreated by a read."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )
        self.db.execute(
            "DELETE FROM inventory_snapshots WHERE character_id = ?",
            (str(character_id),),
        )

        service = SqliteAuthorizedPlayerBootstrapService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        with self.assertRaises(InventoryNotFound):
            service.get_snapshot(self.alice.token, character_id)

        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_snapshots WHERE character_id = ?",
                (str(character_id),),
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM characters WHERE id = ?",
                (character_id,),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM player_state_snapshots WHERE character_id = ?",
                (str(character_id),),
            ).fetchone()[0],
            1,
        )


    def test_concurrent_map_moves_with_same_revision_commit_once(self):
        """Two connections racing one revision cannot both advance the map."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.maps.enter(
            self.alice.token, character_id, "race-enter", 0, 7, 10, 10
        )

        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        second_db.execute("PRAGMA foreign_keys = ON")
        second_maps = SqliteAuthorizedMapService(
            second_db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        self.addCleanup(second_db.close)

        barrier = Barrier(2)

        def move(service, request_id, x, y):
            barrier.wait(timeout=5)
            return service.move(
                self.alice.token, character_id, request_id, 1, 7, x, y
            )

        outcomes = []
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = (
                pool.submit(move, self.maps, "race-left", 11, 10),
                pool.submit(move, second_maps, "race-right", 10, 11),
            )
            for future in futures:
                try:
                    outcomes.append(("committed", future.result(timeout=15)))
                except MapPositionRevisionConflict:
                    outcomes.append(("conflict", None))

        self.assertEqual(
            sorted(kind for kind, _ in outcomes),
            ["committed", "conflict"],
        )
        persisted = self.maps.get_position(self.alice.token, character_id)
        self.assertEqual(persisted.revision, 2)
        self.assertIn(
            (persisted.position.x, persisted.position.y),
            ((11, 10), (10, 11)),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE character_id = ?",
                (str(character_id),),
            ).fetchone()[0],
            2,
        )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(second_db.in_transaction)


    def test_map_move_receipt_replays_after_database_reopen(self):
        """An exact retry after restart returns the durable result only once."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.maps.enter(
            self.alice.token, character_id, "restart-enter", 0, 7, 10, 10
        )
        committed = self.maps.move(
            self.alice.token, character_id, "restart-move", 1, 7, 12, 10
        )
        self.assertFalse(committed.replayed)
        self.assertEqual(committed.snapshot.revision, 2)

        # Reopen the same durable database and rebuild the service facade.
        self.db.close()
        self.db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA foreign_keys = ON")
        self.maps = SqliteAuthorizedMapService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )

        replay = self.maps.move(
            self.alice.token, character_id, "restart-move", 1, 7, 12, 10
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.snapshot, committed.snapshot)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE character_id = ? AND request_id = ?",
                (str(character_id), "restart-move"),
            ).fetchone()[0],
            1,
        )
        self.assertEqual(
            self.maps.get_position(self.alice.token, character_id),
            committed.snapshot,
        )
        self.assertFalse(self.db.in_transaction)

        with self.assertRaises(MapPositionOperationConflict):
            self.maps.move(
                self.alice.token, character_id, "restart-move",
                1, 7, 13, 10,
            )
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM map_position_mutations "
                "WHERE character_id = ? AND request_id = ?",
                (str(character_id), "restart-move"),
            ).fetchone()[0],
            1,
        )


    def test_session_revocation_serializes_with_concurrent_map_movement(self):
        """A movement either commits before revocation or is rejected after it."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.maps.enter(
            self.alice.token, character_id, "revoke-race-enter", 0, 7, 10, 10
        )

        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        second_db.execute("PRAGMA foreign_keys = ON")
        second_sessions = SqliteSessionStore(
            second_db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        self.addCleanup(second_db.close)

        barrier = Barrier(2)

        def move():
            barrier.wait(timeout=5)
            try:
                result = self.maps.move(
                    self.alice.token, character_id, "revoke-race-move",
                    1, 7, 11, 10,
                )
                return ("committed", result)
            except SessionError:
                return ("revoked", None)

        def revoke():
            barrier.wait(timeout=5)
            return second_sessions.revoke(self.alice.token)

        with ThreadPoolExecutor(max_workers=2) as pool:
            move_future = pool.submit(move)
            revoke_future = pool.submit(revoke)
            movement_outcome = move_future.result(timeout=20)
            self.assertTrue(revoke_future.result(timeout=20))

        # BEGIN IMMEDIATE gives the two operations a serial order: movement may
        # commit first, or revocation may win and reject movement. There is no
        # valid outcome in which a protected mutation commits after revocation.
        persisted = self.maps.positions.get(str(character_id))
        if movement_outcome[0] == "committed":
            self.assertEqual(persisted.revision, 2)
            self.assertEqual(
                (persisted.position.x, persisted.position.y), (11, 10)
            )
        else:
            self.assertEqual(movement_outcome[0], "revoked")
            self.assertEqual(persisted.revision, 1)
            self.assertEqual(
                (persisted.position.x, persisted.position.y), (10, 10)
            )

        with self.assertRaises(SessionError):
            self.maps.move(
                self.alice.token, character_id, "post-revoke-move",
                persisted.revision, 7, 12, 10,
            )
        mutation_count = self.db.execute(
            "SELECT count(*) FROM map_position_mutations WHERE character_id=?",
            (str(character_id),),
        ).fetchone()[0]
        self.assertEqual(
            mutation_count, 2 if movement_outcome[0] == "committed" else 1
        )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(second_db.in_transaction)


    def test_account_disable_serializes_with_concurrent_map_movement(self):
        """A map mutation commits before disable or is rejected after it."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.maps.enter(
            self.alice.token, character_id, "disable-race-enter", 0, 7, 10, 10
        )

        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        second_db.execute("PRAGMA foreign_keys = ON")
        second_auth = SqliteAccountAuthService(
            second_db, iterations=100_000, ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        self.addCleanup(second_db.close)

        barrier = Barrier(2)

        def move():
            barrier.wait(timeout=5)
            try:
                result = self.maps.move(
                    self.alice.token, character_id, "disable-race-move",
                    1, 7, 11, 10,
                )
                return ("committed", result)
            except SessionError:
                return ("disabled", None)

        def disable():
            barrier.wait(timeout=5)
            second_auth.disable_account(1)

        with ThreadPoolExecutor(max_workers=2) as pool:
            move_future = pool.submit(move)
            disable_future = pool.submit(disable)
            movement_outcome = move_future.result(timeout=20)
            disable_future.result(timeout=20)

        # Both paths use BEGIN IMMEDIATE. The move may linearize first, but
        # once disable commits the durable session is gone and later writes
        # using the old token must fail.
        status = self.db.execute(
            "SELECT status FROM account_status WHERE account_id = 1"
        ).fetchone()
        self.assertEqual(status, ("disabled",))
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id = 1"
            ).fetchone()[0],
            0,
        )

        persisted = self.maps.positions.get(str(character_id))
        if movement_outcome[0] == "committed":
            self.assertEqual(persisted.revision, 2)
            self.assertEqual(
                (persisted.position.x, persisted.position.y), (11, 10)
            )
        else:
            self.assertEqual(movement_outcome[0], "disabled")
            self.assertEqual(persisted.revision, 1)
            self.assertEqual(
                (persisted.position.x, persisted.position.y), (10, 10)
            )

        with self.assertRaises(SessionError):
            self.maps.move(
                self.alice.token, character_id, "post-disable-move",
                persisted.revision, 7, 12, 10,
            )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(second_db.in_transaction)


    def test_account_disable_serializes_with_concurrent_shop_purchase(self):
        """A purchase is atomic with account disable across SQLite connections."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )

        players = SqliteAuthorizedPlayerStateService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        funded = players.apply(
            self.alice.token, character_id, "shop-disable-fund", 0,
            currency_delta=20,
        )
        self.assertEqual(funded.snapshot.currency, 20)

        shop = SqliteAuthorizedShopService(
            self.db,
            {"potion-offer": ShopOffer("potion-offer", "potion", 3)},
            ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        second_db.execute("PRAGMA foreign_keys = ON")
        second_auth = SqliteAccountAuthService(
            second_db, iterations=100_000, ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        self.addCleanup(second_db.close)

        barrier = Barrier(2)

        def purchase():
            barrier.wait(timeout=5)
            try:
                result = shop.purchase(
                    self.alice.token, character_id, "disable-race-purchase",
                    1, 0, "potion-offer", quantity=2,
                )
                return ("committed", result)
            except SessionError:
                return ("disabled", None)

        def disable():
            barrier.wait(timeout=5)
            second_auth.disable_account(1)

        with ThreadPoolExecutor(max_workers=2) as pool:
            purchase_future = pool.submit(purchase)
            disable_future = pool.submit(disable)
            purchase_outcome = purchase_future.result(timeout=20)
            disable_future.result(timeout=20)

        self.assertEqual(
            self.db.execute(
                "SELECT status FROM account_status WHERE account_id=1"
            ).fetchone(),
            ("disabled",),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=1"
            ).fetchone()[0],
            0,
        )

        player_row = self.db.execute(
            "SELECT currency, revision FROM player_state_snapshots "
            "WHERE character_id=?",
            (character_id,),
        ).fetchone()
        if purchase_outcome[0] == "committed":
            self.assertEqual(player_row, (14, 2))
            self.assertEqual(
                self.db.execute(
                    "SELECT item_id, quantity FROM inventory_items "
                    "WHERE character_id=?",
                    (character_id,),
                ).fetchall(),
                [("potion", 2)],
            )
            self.assertEqual(
                self.db.execute(
                    "SELECT count(*) FROM shop_purchase_receipts"
                ).fetchone()[0],
                1,
            )
        else:
            self.assertEqual(purchase_outcome[0], "disabled")
            self.assertEqual(player_row, (20, 1))
            self.assertEqual(
                self.db.execute(
                    "SELECT count(*) FROM inventory_items WHERE character_id=?",
                    (character_id,),
                ).fetchone()[0],
                0,
            )
            self.assertEqual(
                self.db.execute(
                    "SELECT count(*) FROM shop_purchase_receipts"
                ).fetchone()[0],
                0,
            )

        with self.assertRaises(SessionError):
            shop.purchase(
                self.alice.token, character_id, "post-disable-purchase",
                player_row[1], 0 if purchase_outcome[0] == "disabled" else 1,
                "potion-offer", quantity=1,
            )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(second_db.in_transaction)


    def test_account_disable_serializes_with_concurrent_combat_attack(self):
        """A combat turn commits before disable or is rejected after it."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        combat = SqliteAuthorizedCombatService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )
        combat.create(
            self.alice.token, character_id, "disable-race-battle",
            Battle(
                Fighter(character_id, 20, 7, 2),
                Fighter(9001, 10, 3, 4),
                character_id,
            ),
        )

        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        second_db.execute("PRAGMA foreign_keys = ON")
        second_auth = SqliteAccountAuthService(
            second_db, iterations=100_000, ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        self.addCleanup(second_db.close)
        barrier = Barrier(2)

        def attack():
            barrier.wait(timeout=5)
            try:
                result = combat.attack(
                    self.alice.token, character_id, "disable-race-battle",
                    "disable-race-attack", 0, character_id,
                )
                return ("committed", result)
            except SessionError:
                return ("disabled", None)

        def disable():
            barrier.wait(timeout=5)
            second_auth.disable_account(1)

        with ThreadPoolExecutor(max_workers=2) as pool:
            attack_future = pool.submit(attack)
            disable_future = pool.submit(disable)
            attack_outcome = attack_future.result(timeout=20)
            disable_future.result(timeout=20)

        self.assertEqual(
            self.db.execute(
                "SELECT status FROM account_status WHERE account_id=1"
            ).fetchone(),
            ("disabled",),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=1"
            ).fetchone()[0],
            0,
        )
        revision = self.db.execute(
            "SELECT revision FROM combat_battles WHERE battle_id=?",
            ("disable-race-battle",),
        ).fetchone()[0]
        mutation_count = self.db.execute(
            "SELECT count(*) FROM combat_mutations WHERE battle_id=?",
            ("disable-race-battle",),
        ).fetchone()[0]
        if attack_outcome[0] == "committed":
            self.assertEqual(revision, 1)
            self.assertEqual(mutation_count, 1)
            self.assertEqual(attack_outcome[1].event.damage, 3)
        else:
            self.assertEqual(attack_outcome[0], "disabled")
            self.assertEqual(revision, 0)
            self.assertEqual(mutation_count, 0)

        with self.assertRaises(SessionError):
            combat.attack(
                self.alice.token, character_id, "disable-race-battle",
                "post-disable-attack", revision, character_id,
            )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(second_db.in_transaction)

    def test_account_disable_serializes_with_concurrent_quest_reward(self):
        """A quest item grant commits before disable or is rejected after it."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )

        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        second_db.execute("PRAGMA foreign_keys = ON")
        second_auth = SqliteAccountAuthService(
            second_db, iterations=100_000, ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        self.addCleanup(second_db.close)
        barrier = Barrier(2)

        def grant():
            barrier.wait(timeout=5)
            try:
                result = self.quest_awards.grant_once(
                    self.alice.token, character_id, "disable-race-quest-award",
                    0, 77, "quest-gem", 1,
                )
                return ("committed", result)
            except SessionError:
                return ("disabled", None)

        def disable():
            barrier.wait(timeout=5)
            second_auth.disable_account(1)

        with ThreadPoolExecutor(max_workers=2) as pool:
            grant_future = pool.submit(grant)
            disable_future = pool.submit(disable)
            grant_outcome = grant_future.result(timeout=20)
            disable_future.result(timeout=20)

        self.assertEqual(
            self.db.execute(
                "SELECT status FROM account_status WHERE account_id=1"
            ).fetchone(),
            ("disabled",),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=1"
            ).fetchone()[0],
            0,
        )
        item_count = self.db.execute(
            "SELECT count(*) FROM inventory_items "
            "WHERE character_id=? AND item_id='quest-gem'",
            (character_id,),
        ).fetchone()[0]
        award_count = self.db.execute(
            "SELECT count(*) FROM quest_inventory_awards "
            "WHERE character_id=? AND quest_id=77 AND item_id='quest-gem'",
            (str(character_id),),
        ).fetchone()[0]
        if grant_outcome[0] == "committed":
            self.assertEqual(item_count, 1)
            self.assertEqual(award_count, 1)
            self.assertTrue(grant_outcome[1].awarded)
        else:
            self.assertEqual(grant_outcome[0], "disabled")
            self.assertEqual(item_count, 0)
            self.assertEqual(award_count, 0)

        with self.assertRaises(SessionError):
            self.quest_awards.grant_once(
                self.alice.token, character_id, "post-disable-quest-award",
                0, 78, "quest-gem", 1,
            )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(second_db.in_transaction)


    def test_expired_session_cannot_mutate_inventory_after_character_bootstrap(self):
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice"
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )

        # Expiry is evaluated by the same durable session authority used by
        # each service; advance beyond the synthetic 300-second TTL.
        self.now[0] += 301

        with self.assertRaises(SessionError):
            self.inventory.apply(
                self.alice.token, character_id, "expired-seed",
                0, [("potion", 1)],
            )
        with self.assertRaises(SessionError):
            self.maps.get_position(self.alice.token, character_id)

        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_mutations"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_items"
            ).fetchone()[0],
            0,
        )


    def test_expired_session_cannot_award_quest_inventory(self):
        """An expired bearer token cannot create a quest item or award receipt."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        self.inventory.create(
            self.alice.token, character_id, capacity=4, max_stack=10
        )

        # The quest award service shares the same durable session authority.
        self.now[0] += 301
        with self.assertRaises(SessionError):
            self.quest_awards.grant_once(
                self.alice.token,
                character_id,
                "expired-quest-award",
                0,
                42,
                "synthetic-gem",
                1,
            )

        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM quest_inventory_awards"
            ).fetchone()[0],
            0,
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM inventory_items"
            ).fetchone()[0],
            0,
        )
        self.assertFalse(self.db.in_transaction)


    def test_account_disable_serializes_with_concurrent_player_state_mutation(self):
        """A progression update commits before disable or is rejected after it."""
        bootstrap = self.characters.create_with_initial_state(
            self.alice.token, "Alice", level=2, experience=17
        )
        character_id = bootstrap.character.character_id
        players = SqliteAuthorizedPlayerStateService(
            self.db, ttl_seconds=300, clock=lambda: self.now[0]
        )

        second_db = sqlite3.connect(
            self.path, timeout=10, isolation_level=None,
            check_same_thread=False,
        )
        second_db.execute("PRAGMA foreign_keys = ON")
        second_auth = SqliteAccountAuthService(
            second_db, iterations=100_000, ttl_seconds=300,
            clock=lambda: self.now[0],
        )
        self.addCleanup(second_db.close)
        barrier = Barrier(2)

        def mutate():
            barrier.wait(timeout=5)
            try:
                result = players.apply(
                    self.alice.token, character_id, "disable-race-player-state",
                    0, experience_delta=5, currency_delta=7,
                )
                return ("committed", result)
            except SessionError:
                return ("disabled", None)

        def disable():
            barrier.wait(timeout=5)
            second_auth.disable_account(1)

        with ThreadPoolExecutor(max_workers=2) as pool:
            mutation_future = pool.submit(mutate)
            disable_future = pool.submit(disable)
            mutation_outcome = mutation_future.result(timeout=20)
            disable_future.result(timeout=20)

        self.assertEqual(
            self.db.execute(
                "SELECT status FROM account_status WHERE account_id=1"
            ).fetchone(),
            ("disabled",),
        )
        self.assertEqual(
            self.db.execute(
                "SELECT count(*) FROM durable_sessions WHERE account_id=1"
            ).fetchone()[0],
            0,
        )
        persisted = players.players.get(str(character_id))
        mutation_count = self.db.execute(
            "SELECT count(*) FROM player_state_mutations WHERE character_id=?",
            (str(character_id),),
        ).fetchone()[0]
        if mutation_outcome[0] == "committed":
            self.assertEqual(persisted.experience, 22)
            self.assertEqual(persisted.currency, 7)
            self.assertEqual(persisted.revision, 1)
            self.assertEqual(mutation_count, 1)
            self.assertEqual(mutation_outcome[1].snapshot, persisted)
        else:
            self.assertEqual(mutation_outcome[0], "disabled")
            self.assertEqual(persisted.experience, 17)
            self.assertEqual(persisted.currency, 0)
            self.assertEqual(persisted.revision, 0)
            self.assertEqual(mutation_count, 0)

        with self.assertRaises(SessionError):
            players.apply(
                self.alice.token, character_id, "post-disable-player-state",
                persisted.revision, experience_delta=1,
            )
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(second_db.in_transaction)


if __name__ == "__main__":
    unittest.main()
