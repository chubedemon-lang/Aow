"""Tests for the verified, non-overwriting SQLite backup utility."""
import json
import os
import stat
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from tools.sqlite_backup import BackupError, create_backup, main, verify_backup


def make_database(path, *, foreign_key_violation=False):
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA foreign_keys = OFF" if foreign_key_violation
                           else "PRAGMA foreign_keys = ON")
        connection.executescript(
            """CREATE TABLE accounts (
                   id INTEGER PRIMARY KEY,
                   username TEXT NOT NULL UNIQUE
               );
               CREATE TABLE characters (
                   id INTEGER PRIMARY KEY,
                   account_id INTEGER NOT NULL,
                   name TEXT NOT NULL,
                   FOREIGN KEY(account_id) REFERENCES accounts(id)
               );
               INSERT INTO accounts(id, username) VALUES (1, 'alice');"""
        )
        if foreign_key_violation:
            connection.execute(
                "INSERT INTO characters(id, account_id, name) VALUES (1, 999, 'orphan')"
            )
        else:
            connection.execute(
                "INSERT INTO characters(id, account_id, name) VALUES (1, 1, 'hero')"
            )
        connection.commit()
    finally:
        connection.close()


class SqliteBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source.sqlite3"
        self.destination = self.root / "backup.sqlite3"
        make_database(self.source)

    def test_creates_verified_backup_without_changing_source(self):
        source_before = self.source.read_bytes()
        report = create_backup(self.source, self.destination)
        self.assertEqual(self.source.read_bytes(), source_before)
        self.assertEqual(report.integrity, "ok")
        self.assertEqual(report.foreign_key_violations, 0)
        self.assertGreaterEqual(report.page_count, 1)
        self.assertEqual(report.tables, ("accounts", "characters"))
        self.assertEqual(report.destination, str(self.destination))

        connection = sqlite3.connect(self.destination)
        try:
            self.assertEqual(
                connection.execute("SELECT name FROM characters").fetchone(),
                ("hero",),
            )
            self.assertEqual(connection.execute("PRAGMA quick_check").fetchall(),
                             [("ok",)])
        finally:
            connection.close()

    def test_includes_committed_wal_content(self):
        wal_source = self.root / "wal-source.sqlite3"
        connection = sqlite3.connect(wal_source)
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, value TEXT)")
            connection.execute("INSERT INTO events(value) VALUES ('committed-in-wal')")
            connection.commit()
            wal_destination = self.root / "wal-backup.sqlite3"
            report = create_backup(wal_source, wal_destination)
            self.assertIn("events", report.tables)
            copied = sqlite3.connect(wal_destination)
            try:
                self.assertEqual(
                    copied.execute("SELECT value FROM events").fetchone(),
                    ("committed-in-wal",),
                )
            finally:
                copied.close()
        finally:
            connection.close()

    def test_refuses_to_overwrite_existing_destination(self):
        self.destination.write_bytes(b"keep-existing-file")
        with self.assertRaises(BackupError):
            create_backup(self.source, self.destination)
        self.assertEqual(self.destination.read_bytes(), b"keep-existing-file")

    def test_refuses_hardlink_alias_as_destination(self):
        alias = self.root / "source-hardlink.sqlite3"
        try:
            os.link(self.source, alias)
        except (OSError, NotImplementedError):
            self.skipTest("hard links are unavailable on this platform")

        original = self.source.read_bytes()
        with self.assertRaises(BackupError):
            create_backup(self.source, alias)

        self.assertEqual(self.source.read_bytes(), original)
        self.assertEqual(alias.read_bytes(), original)
        self.assertEqual(os.stat(self.source).st_ino, os.stat(alias).st_ino)

    def test_refuses_source_equal_to_destination(self):
        with self.assertRaises(BackupError):
            create_backup(self.source, self.source)
        self.assertTrue(self.source.is_file())

    def test_rejects_missing_directory_and_memory_sources(self):
        for source in (
            self.root / "missing.sqlite3",
            self.root,
            ":memory:",
        ):
            with self.subTest(source=str(source)):
                with self.assertRaises(BackupError):
                    create_backup(source, self.destination)

    def test_rejects_symlink_source(self):
        link = self.root / "source-link.sqlite3"
        try:
            link.symlink_to(self.source)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable on this platform")
        with self.assertRaises(BackupError):
            create_backup(link, self.destination)

    def test_rejects_symlink_destination(self):
        link = self.root / "backup-link.sqlite3"
        try:
            link.symlink_to(self.source)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable on this platform")
        with self.assertRaises(BackupError):
            create_backup(self.source, link)
        self.assertTrue(self.source.is_file())

    def test_rejects_foreign_key_corruption_and_cleans_temporary_file(self):
        broken = self.root / "broken.sqlite3"
        make_database(broken, foreign_key_violation=True)
        destination = self.root / "must-not-publish.sqlite3"
        with self.assertRaises(BackupError):
            create_backup(broken, destination)
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.glob(".must-not-publish.sqlite3.*.tmp")), [])


    def test_does_not_replace_destination_created_during_publication(self):
        destination = self.root / "raced-backup.sqlite3"

        def create_competing_file(_temporary, target):
            Path(target).write_bytes(b"created-by-another-process")
            raise FileExistsError("destination appeared after preflight")

        with patch("tools.sqlite_backup.os.link", side_effect=create_competing_file):
            with self.assertRaises(BackupError):
                create_backup(self.source, destination)

        self.assertEqual(
            destination.read_bytes(), b"created-by-another-process"
        )
        self.assertEqual(
            list(self.root.glob(".raced-backup.sqlite3.*.tmp")), []
        )

    def test_rejects_non_sqlite_source_and_cleans_temporary_file(self):
        invalid = self.root / "not-a-database.sqlite3"
        invalid.write_bytes(b"not sqlite")
        destination = self.root / "invalid-copy.sqlite3"
        with self.assertRaises(BackupError):
            create_backup(invalid, destination)
        self.assertFalse(destination.exists())
        self.assertEqual(list(self.root.glob(".invalid-copy.sqlite3.*.tmp")), [])

    def test_rejects_missing_destination_directory(self):
        destination = self.root / "missing-directory" / "backup.sqlite3"
        with self.assertRaises(BackupError):
            create_backup(self.source, destination)
        self.assertFalse(destination.parent.exists())

    def test_unicode_destination_path(self):
        destination = self.root / "bản-sao.sqlite3"
        report = create_backup(self.source, destination)
        self.assertTrue(destination.is_file())
        self.assertEqual(report.integrity, "ok")


    def test_backup_permissions_are_owner_only_on_posix(self):
        if os.name != "posix":
            self.skipTest("POSIX permission bits are unavailable")
        report = create_backup(self.source, self.destination)
        mode = stat.S_IMODE(self.destination.stat().st_mode)
        self.assertEqual(mode & 0o077, 0)
        self.assertEqual(report.integrity, "ok")

    def test_fails_closed_when_atomic_hard_links_are_unavailable(self):
        destination = self.root / "no-hardlink.sqlite3"
        with patch("tools.sqlite_backup.os.link", side_effect=OSError("unsupported")):
            with self.assertRaises(BackupError):
                create_backup(self.source, destination)
        self.assertFalse(destination.exists())
        self.assertEqual(
            list(self.root.glob(".no-hardlink.sqlite3.*.tmp")),
            [],
        )

    def test_cli_emits_aggregate_report_without_database_rows(self):
        output = StringIO()
        with redirect_stdout(output):
            result = main([str(self.source), str(self.destination)])
        self.assertEqual(result, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["integrity"], "ok")
        self.assertEqual(report["foreign_key_violations"], 0)
        self.assertNotIn("alice", output.getvalue())
        self.assertNotIn("hero", output.getvalue())

    def test_cli_returns_error_and_preserves_existing_destination(self):
        self.destination.write_bytes(b"preserve-this-file")
        errors = StringIO()
        with redirect_stderr(errors):
            with self.assertRaises(SystemExit) as raised:
                main([str(self.source), str(self.destination)])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("backup failed", errors.getvalue())
        self.assertEqual(self.destination.read_bytes(), b"preserve-this-file")


    def test_verifies_existing_backup_read_only(self):
        create_backup(self.source, self.destination)
        before = self.destination.read_bytes()
        report = verify_backup(self.destination)
        self.assertEqual(report.integrity, "ok")
        self.assertEqual(report.foreign_key_violations, 0)
        self.assertEqual(report.tables, ("accounts", "characters"))
        self.assertEqual(self.destination.read_bytes(), before)

    def test_verify_rejects_corrupt_file(self):
        corrupt = self.root / "corrupt-backup.sqlite3"
        corrupt.write_bytes(b"not sqlite")
        with self.assertRaises(BackupError):
            verify_backup(corrupt)

    def test_verify_rejects_symlink_without_reading_target(self):
        target = self.root / "valid-target.sqlite3"
        create_backup(self.source, target)
        link = self.root / "backup-link.sqlite3"
        try:
            link.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable on this platform")

        before = target.read_bytes()
        with self.assertRaises(BackupError):
            verify_backup(link)
        self.assertEqual(target.read_bytes(), before)
        self.assertTrue(link.is_symlink())

    def test_verify_cli_mode_reports_read_only_success(self):
        create_backup(self.source, self.destination)
        before = self.destination.read_bytes()
        output = StringIO()
        with redirect_stdout(output):
            result = main(["--verify-only", str(self.destination)])
        self.assertEqual(result, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["integrity"], "ok")
        self.assertEqual(report["foreign_key_violations"], 0)
        self.assertNotIn("alice", output.getvalue())
        self.assertEqual(self.destination.read_bytes(), before)

    def test_verify_cli_mode_rejects_extra_destination(self):
        with redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit) as raised:
                main(["--verify-only", str(self.source), str(self.destination)])
        self.assertEqual(raised.exception.code, 2)
        self.assertFalse(self.destination.exists())


if __name__ == "__main__":
    unittest.main()
