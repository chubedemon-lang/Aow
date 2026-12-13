"""Safety and recovery tests for the SQLite restore rehearsal."""
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from server.mock import Domain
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
