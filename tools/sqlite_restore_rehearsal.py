"""Safe restore rehearsal for local synthetic SQLite backups.

Restores only to a new path, verifies the copied database, and runs the
read-only schema audits applicable to recognized synthetic schemas. It never
starts a listener, migrates data, repairs rows, or modifies the source.
"""
from dataclasses import asdict, dataclass
import argparse
import json
import os
from pathlib import Path
import sqlite3
import tempfile

from tools.server_preflight import PreflightError, REQUIRED_COLUMNS, inspect_synthetic_database
from tools.sqlite_backup import (
    BackupError,
    _destination_path,
    _source_path,
    _validate_backup,
    verify_backup,
)
from tools.sqlite_domain_audit import (
    DomainAuditError,
    _DOMAIN_TABLES,
    inspect_domain_database,
)


class RestoreRehearsalError(ValueError):
    """The restore rehearsal could not be completed safely."""


@dataclass(frozen=True)
class RestoreReport:
    destination: str
    page_count: int
    tables: tuple[str, ...]
    integrity: str
    foreign_key_violations: int
    schema_checks: dict


def _audit_restored_database(path, tables):
    """Run only applicable, read-only audits; reject partial known schemas."""
    base_present = REQUIRED_COLUMNS.keys() & tables
    domain_present = _DOMAIN_TABLES & tables
    if not base_present and not domain_present:
        raise RestoreRehearsalError("restored database has no recognized synthetic schema")

    checks = {}
    if base_present:
        try:
            checks["base_synthetic"] = inspect_synthetic_database(path)
        except PreflightError as exc:
            raise RestoreRehearsalError("base synthetic schema audit failed") from exc

    if domain_present:
        try:
            result = inspect_domain_database(path)
        except DomainAuditError as exc:
            raise RestoreRehearsalError("domain schema audit failed") from exc
        if result["status"] != "ok":
            raise RestoreRehearsalError("domain schema was not fully audited")
        checks["domain"] = result
    return checks


def rehearse_restore(source, destination):
    """Restore a verified backup to a new file and audit it without overwriting.

    Publication uses an atomic hard link in the destination directory. If the
    destination appears concurrently, the operation fails without replacing it.
    """
    try:
        source_path = _source_path(source)
        destination_path = _destination_path(destination)
        if source_path == destination_path:
            raise RestoreRehearsalError("source and destination must differ")
        # Validate the input before creating output.
        if destination_path.exists():
            raise RestoreRehearsalError("destination already exists")
        verify_backup(source_path)
    except RestoreRehearsalError:
        raise
    except (BackupError, OSError, ValueError) as exc:
        raise RestoreRehearsalError("source backup or destination is invalid") from exc

    temp_path = None
    source_db = None
    restored_db = None
    published = False
    primary_error = None
    try:
        fd, temp_name = tempfile.mkstemp(
            prefix="." + destination_path.name + ".",
            suffix=".restore.tmp",
            dir=str(destination_path.parent),
        )
        os.close(fd)
        temp_path = Path(temp_name)
        os.chmod(temp_path, 0o600)

        source_db = sqlite3.connect(
            source_path.as_uri() + "?mode=ro", uri=True, timeout=10,
            isolation_level=None,
        )
        restored_db = sqlite3.connect(
            str(temp_path), timeout=10, isolation_level=None,
        )
        source_db.backup(restored_db)
        restored_db.close()
        restored_db = None
        source_db.close()
        source_db = None

        verify = sqlite3.connect(
            temp_path.as_uri() + "?mode=ro", uri=True, timeout=10,
            isolation_level=None,
        )
        try:
            page_count, tables_tuple = _validate_backup(verify)
        finally:
            verify.close()

        tables = set(tables_tuple)
        schema_checks = _audit_restored_database(temp_path, tables)
        with temp_path.open("rb+") as stream:
            os.fsync(stream.fileno())

        os.link(str(temp_path), str(destination_path))
        published = True
        if os.name == "posix":
            # Persist the new destination entry before removing the temporary
            # name. A crash between these operations must not leave durability
            # dependent on a later cleanup fsync.
            directory_fd = os.open(str(destination_path.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        temp_path.unlink()
        temp_path = None
        if os.name == "posix":
            directory_fd = os.open(str(destination_path.parent), os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)

        return RestoreReport(
            destination=str(destination_path),
            page_count=page_count,
            tables=tables_tuple,
            integrity="ok",
            foreign_key_violations=0,
            schema_checks=schema_checks,
        )
    except RestoreRehearsalError as exc:
        primary_error = exc
        raise
    except (OSError, sqlite3.Error, BackupError, DomainAuditError, PreflightError) as exc:
        # Once the no-replace hard link succeeds, the destination is a complete,
        # already-audited database. Never unlink it during rollback: another
        # process could replace that path before cleanup, causing us to delete
        # a file we do not own. Report post-publication failures explicitly.
        if published:
            message = "verified restore was published; post-publication cleanup or durability step failed"
        else:
            message = "restore rehearsal failed; no usable restore was published"
        primary_error = RestoreRehearsalError(message)
        raise primary_error from exc
    finally:
        if restored_db is not None:
            restored_db.close()
        if source_db is not None:
            source_db.close()
        if temp_path is not None:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as cleanup_error:
                # A cleanup failure must not replace the primary restore error.
                # When no exception is active, surface cleanup failure explicitly.
                if primary_error is None:
                    raise RestoreRehearsalError(
                        "restore temporary-file cleanup failed"
                    ) from cleanup_error
                if hasattr(primary_error, "add_note"):
                    primary_error.add_note(
                        "temporary restore file cleanup also failed"
                    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", help="existing verified SQLite backup")
    parser.add_argument("destination", help="new restore path; must not exist")
    args = parser.parse_args(argv)
    try:
        report = rehearse_restore(args.source, args.destination)
    except RestoreRehearsalError as exc:
        parser.exit(2, "restore rehearsal failed: " + str(exc) + "\n")
    print(json.dumps(asdict(report), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
