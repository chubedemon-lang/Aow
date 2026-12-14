"""Safety and recovery tests for the SQLite restore rehearsal."""
import json
import os
import sqlite3
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from server.mock import Domain
from server.sqlite_inventory_store import SqliteInventoryStore
from server.sqlite_map_position_store import SqliteMapPositionStore
from server.sqlite_player_state_store import SqlitePlayerStateStore
from server.sqlite_quest_inventory_award_store import SqliteQuestInventoryAwardStore
from server.sqlite_reward_ledger import SqliteRewardLedger
from server.sqlite_shop_store import ShopOffer, SqliteShopStore
from tools.sqlite_backup import create_backup
from tools.sqlite_restore_rehearsal import (
    RestoreRehearsalError,
    main,
    rehearse_restore,
)


class SqliteRestoreRehearsalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source.sqlite3"
        self.backup = self.root / "backup.sqlite3"
        self.restored = self.root / "restored.sqlite3"
        domain = Domain(self.source)
        domain.create_character("synthetic-user", "synthetic-hero")
        create_backup(self.source, self.backup)

    def test_restores_and_audits_extended_domain_receipts(self):
        source = self.root / "extended.sqlite3"
        backup = self.root / "extended-backup.sqlite3"
        destination = self.root / "extended-restore.sqlite3"
        connection = sqlite3.connect(source, isolation_level=None)
        try:
            players = SqlitePlayerStateStore(connection)
            players.create("hero", currency=25)
            players.apply("hero", "earn-1", 0, currency_delta=5)
            inventory = SqliteInventoryStore(connection)
            inventory.create("hero", capacity=8, max_stack=20)
            inventory.apply("hero", "grant-1", 0, [("potion", 3)])
            awards = SqliteQuestInventoryAwardStore(connection, inventory)
            awards.grant_once("hero", "quest-award-1", 1, 7, "gem", 2)
            positions = SqliteMapPositionStore(connection)
            positions.create("hero")
            positions.enter("hero", "enter-1", 0, 7, 10, -4)
            rewards = SqliteRewardLedger(connection)
            rewards.grant_once("reward-1", "hero", 7, "gem", 2)
            shop = SqliteShopStore(
                connection,
                {"potion-pack": ShopOffer("potion-pack", "potion", 3)},
            )
            shop.purchase(
                "hero", "shop-purchase-1",
                expected_player_revision=1,
                expected_inventory_revision=2,
                offer_id="potion-pack",
                quantity=2,
            )
        finally:
            connection.close()

        create_backup(source, backup)
        report = rehearse_restore(backup, destination)
        self.assertIn("domain", report.schema_checks)
        self.assertEqual(report.schema_checks["domain"]["status"], "ok")
        self.assertEqual(
            report.schema_checks["domain"]["audits"]["quest_inventory_awards"][
                "linked_inventory_mutations"
            ],
            1,
        )
        self.assertEqual(
            report.schema_checks["domain"]["audits"]["shop"]["purchases"], 1
        )

    def test_rejects_partial_extended_domain_schema(self):
        partial = self.root / "partial-domain.sqlite3"
        with sqlite3.connect(partial) as connection:
            connection.execute(
                "CREATE TABLE inventory_snapshots (player_id TEXT PRIMARY KEY)"
            )
        partial_backup = self.root / "partial-domain-backup.sqlite3"
        create_backup(partial, partial_backup)
        destination = self.root / "partial-domain-restore.sqlite3"
        with self.assertRaisesRegex(RestoreRehearsalError, "domain schema audit failed"):
            rehearse_restore(partial_backup, destination)
        self.assertFalse(destination.exists())

    def test_restores_and_audits_base_synthetic_schema(self):
        source_before = self.source.read_bytes()
        backup_before = self.backup.read_bytes()
        report = rehearse_restore(self.backup, self.restored)
        self.assertEqual(report.integrity, "ok")
        self.assertEqual(report.foreign_key_violations, 0)
        self.assertIn("base_synthetic", report.schema_checks)
        self.assertEqual(self.source.read_bytes(), source_before)
        self.assertEqual(self.backup.read_bytes(), backup_before)
        with sqlite3.connect(self.restored) as connection:
            self.assertEqual(
                connection.execute("SELECT name FROM characters").fetchone(),
                ("synthetic-hero",),
            )
            self.assertEqual(connection.execute("PRAGMA quick_check").fetchone(), ("ok",))

    def test_restore_can_be_reopened_after_publication(self):
        rehearse_restore(self.backup, self.restored)
        connection = sqlite3.connect(self.restored)
        try:
            self.assertEqual(
                connection.execute("SELECT username FROM accounts").fetchone(),
                ("synthetic-user",),
            )
        finally:
            connection.close()

    def test_refuses_existing_destination_without_modifying_it(self):
        self.restored.write_bytes(b"keep-this-destination")
        with self.assertRaises(RestoreRehearsalError):
            rehearse_restore(self.backup, self.restored)
        self.assertEqual(self.restored.read_bytes(), b"keep-this-destination")

    def test_rejects_partial_base_schema_and_publishes_nothing(self):
        partial = self.root / "partial.sqlite3"
        with sqlite3.connect(partial) as connection:
            connection.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY)")
        partial_backup = self.root / "partial-backup.sqlite3"
        create_backup(partial, partial_backup)
        destination = self.root / "partial-restore.sqlite3"
        with self.assertRaisesRegex(RestoreRehearsalError, "base synthetic schema audit failed"):
            rehearse_restore(partial_backup, destination)
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.glob(".partial-restore.sqlite3.*.restore.tmp")), [])

    def test_rejects_unrecognized_schema(self):
        unknown = self.root / "unknown.sqlite3"
        with sqlite3.connect(unknown) as connection:
            connection.execute("CREATE TABLE unrelated (value TEXT)")
        unknown_backup = self.root / "unknown-backup.sqlite3"
        create_backup(unknown, unknown_backup)
        destination = self.root / "unknown-restore.sqlite3"
        with self.assertRaisesRegex(RestoreRehearsalError, "no recognized synthetic schema"):
            rehearse_restore(unknown_backup, destination)
        self.assertFalse(destination.exists())

    def test_rejects_corrupt_source_backup(self):
        corrupt = self.root / "corrupt.sqlite3"
        corrupt.write_bytes(b"not sqlite")
        destination = self.root / "corrupt-restore.sqlite3"
        with self.assertRaises(RestoreRehearsalError):
            rehearse_restore(corrupt, destination)
        self.assertFalse(destination.exists())

    def test_rejects_source_symlink(self):
        link = self.root / "backup-link.sqlite3"
        try:
            link.symlink_to(self.backup)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with self.assertRaises(RestoreRehearsalError):
            rehearse_restore(link, self.restored)
        self.assertFalse(self.restored.exists())

    def test_destination_appearing_during_publication_is_preserved(self):
        destination = self.root / "raced.sqlite3"

        def competing_link(_temporary, target):
            Path(target).write_bytes(b"created-concurrently")
            raise FileExistsError("destination appeared")

        with patch("tools.sqlite_restore_rehearsal.os.link", side_effect=competing_link):
            with self.assertRaises(RestoreRehearsalError):
                rehearse_restore(self.backup, destination)
        self.assertEqual(destination.read_bytes(), b"created-concurrently")
        self.assertEqual(list(self.root.glob(".raced.sqlite3.*.restore.tmp")), [])

    def test_post_publication_temp_cleanup_failure_preserves_verified_destination(self):
        original_unlink = Path.unlink
        failed = {"once": False}

        def fail_first_temp_unlink(path, *args, **kwargs):
            if path.name.endswith(".restore.tmp") and not failed["once"]:
                failed["once"] = True
                raise OSError("simulated interruption after publication")
            return original_unlink(path, *args, **kwargs)

        with patch.object(Path, "unlink", new=fail_first_temp_unlink):
            with self.assertRaisesRegex(
                RestoreRehearsalError, "verified restore was published"
            ):
                rehearse_restore(self.backup, self.restored)

        self.assertTrue(failed["once"])
        self.assertTrue(self.restored.exists())
        with sqlite3.connect(self.restored) as connection:
            self.assertEqual(connection.execute("PRAGMA quick_check").fetchone(), ("ok",))
            self.assertEqual(
                connection.execute("SELECT name FROM characters").fetchone(),
                ("synthetic-hero",),
            )
        self.assertEqual(list(self.root.glob(".restored.sqlite3.*.restore.tmp")), [])

    def test_destination_directory_is_synced_before_temp_name_removal(self):
        events = []
        real_fsync = os.fsync
        real_unlink = Path.unlink

        def record_fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                events.append("directory_fsync")
            return real_fsync(fd)

        def record_unlink(path, *args, **kwargs):
            if path.name.endswith(".restore.tmp"):
                events.append("temporary_unlink")
            return real_unlink(path, *args, **kwargs)

        with patch("tools.sqlite_restore_rehearsal.os.fsync", side_effect=record_fsync):
            with patch.object(Path, "unlink", new=record_unlink):
                rehearse_restore(self.backup, self.restored)

        self.assertEqual(
            events,
            ["directory_fsync", "temporary_unlink", "directory_fsync"],
        )

    def test_temp_cleanup_failure_does_not_mask_primary_restore_error(self):
        original_unlink = Path.unlink
        cleanup_attempts = []

        def fail_publication(_source, _destination):
            raise OSError("simulated publication failure")

        def fail_temp_cleanup(path, *args, **kwargs):
            if path.name.endswith(".restore.tmp"):
                cleanup_attempts.append(path)
                raise OSError("simulated persistent cleanup failure")
            return original_unlink(path, *args, **kwargs)

        with patch("tools.sqlite_restore_rehearsal.os.link", side_effect=fail_publication):
            with patch.object(Path, "unlink", new=fail_temp_cleanup):
                with self.assertRaisesRegex(
                    RestoreRehearsalError, "no usable restore was published"
                ) as raised:
                    rehearse_restore(self.backup, self.restored)

        self.assertFalse(self.restored.exists())
        self.assertEqual(len(cleanup_attempts), 1)
        self.assertTrue(cleanup_attempts[0].exists())
        self.assertIn(
            "temporary restore file cleanup also failed",
            getattr(raised.exception, "__notes__", []),
        )
        # Remove only the exact temporary file created by this test.
        original_unlink(cleanup_attempts[0])

    def test_cli_emits_aggregate_metadata_only(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main([str(self.backup), str(self.restored)]), 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["integrity"], "ok")
        self.assertNotIn("synthetic-user", output.getvalue())
        self.assertNotIn("synthetic-hero", output.getvalue())

    def test_cli_refuses_existing_destination(self):
        self.restored.write_bytes(b"preserve")
        with redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit) as raised:
                main([str(self.backup), str(self.restored)])
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.restored.read_bytes(), b"preserve")


if __name__ == "__main__":
    unittest.main()
