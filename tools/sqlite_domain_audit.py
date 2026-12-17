"""Read-only integrity audit for the synthetic SQLite domain stores.

This tool does not create schemas, repair records, start a server or infer AOW
protocol behavior. It opens an existing database with SQLite query_only enabled.
"""
import argparse
import json
import os
import stat
from pathlib import Path
import sqlite3

from server.sqlite_inventory_store import SqliteInventoryStore
from server.sqlite_map_position_store import SqliteMapPositionStore
from server.sqlite_player_state_store import SqlitePlayerStateStore
from server.sqlite_quest_inventory_award_store import SqliteQuestInventoryAwardStore
from server.sqlite_reward_ledger import SqliteRewardLedger
from server.sqlite_shop_store import SqliteShopStore


class DomainAuditError(ValueError):
    """The database could not be safely audited."""


_STORE_SPECS = (
    (
        "inventory",
        SqliteInventoryStore,
        {"inventory_snapshots", "inventory_items", "inventory_mutations"},
    ),
    (
        "quest_inventory_awards",
        SqliteQuestInventoryAwardStore,
        {"quest_inventory_awards"},
    ),
    (
        "player_state",
        SqlitePlayerStateStore,
        {"player_state_snapshots", "player_state_mutations"},
    ),
    (
        "map_position",
        SqliteMapPositionStore,
        {"map_position_snapshots", "map_position_mutations"},
    ),
    (
        "reward_ledger",
        SqliteRewardLedger,
        {"reward_balances", "reward_receipts"},
    ),
)

# Triggers attached to domain tables can silently alter writes made by another
# process. The audit is intentionally strict: operators must review and remove
# such schema extensions before this database is accepted for synthetic use.
_DOMAIN_TABLES = frozenset().union(
    *(required for _name, _store_type, required in _STORE_SPECS),
    {
        "shop_purchase_receipts",
        # Optional reward-ledger linkage table; the reward store itself
        # rejects triggers here even when this table is provisioned separately.
        "quest_award_keys",
        "player_state_snapshots",
        "player_state_mutations",
        "inventory_snapshots",
        "inventory_items",
        "inventory_mutations",
        "inventory_creations",
        "player_state_creations",
    },
)


def _reject_domain_triggers(connection, existing_tables):
    protected = sorted(_DOMAIN_TABLES & existing_tables)
    if not protected:
        return
    placeholders = ",".join("?" for _ in protected)
    rows = connection.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type='trigger' AND tbl_name IN (" + placeholders + ") "
        "ORDER BY name",
        protected,
    ).fetchall()
    if rows:
        raise DomainAuditError(
            "unexpected triggers are attached to audited domain tables"
        )


_REQUIRED_ORDERED_INDEXES = {
    "inventory_mutations": ("character_id", "result_revision"),
    "player_state_mutations": ("character_id", "result_revision"),
    "map_position_mutations": ("character_id", "result_revision"),
}


def _validate_ordered_domain_indexes(connection, existing_tables):
    """Validate the complete key-column contract, including collation/order."""
    for table, expected_columns in _REQUIRED_ORDERED_INDEXES.items():
        if table not in existing_tables:
            continue
        index_name = table + "_character"
        # The exact pre-baseline player-state schema is a supported read-only
        # legacy format. It predates both the creation table and this index;
        # the store's integrity verifier below validates that legacy shape.
        # Do not mistake this known format for a dropped index in the current
        # schema: any partial/extended shape still follows strict validation.
        if table == "player_state_mutations":
            snapshot_columns = {
                row[1] for row in connection.execute(
                    "PRAGMA table_info(player_state_snapshots)"
                ).fetchall()
            }
            creation_table = connection.execute(
                "SELECT 1 FROM sqlite_master "
                "WHERE type='table' AND name='player_state_creations'"
            ).fetchone()
            named_index = connection.execute(
                "SELECT 1 FROM sqlite_master "
                "WHERE type='index' AND name=?",
                (index_name,),
            ).fetchone()
            if (
                "baseline_version" not in snapshot_columns
                and creation_table is None
                and named_index is None
            ):
                continue

        rows = connection.execute(
            "PRAGMA index_list(" + table + ")"
        ).fetchall()
        matches = [row for row in rows if row[1] == index_name]
        if (len(matches) != 1 or int(matches[0][2]) != 0
                or matches[0][3] != "c"
                or (len(matches[0]) > 4 and int(matches[0][4]) != 0)):
            raise DomainAuditError("required domain index contract is invalid")
        quoted = '"' + index_name.replace('"', '""') + '"'
        key_rows = [
            row for row in connection.execute(
                "PRAGMA index_xinfo(" + quoted + ")"
            ).fetchall()
            if int(row[5]) == 1
        ]
        actual = tuple(
            (row[2], int(row[3]), str(row[4]).upper())
            for row in key_rows
        )
        expected = tuple((column, 0, "BINARY") for column in expected_columns)
        if actual != expected:
            raise DomainAuditError("required domain index key layout is invalid")


def _file_identity(path):
    """Return the filesystem identity used for a best-effort race check.

    This detects ordinary pathname replacement during open; it is not an
    atomic descriptor-to-SQLite handoff and must not be described as a full
    TOCTOU guarantee on every platform.
    """
    info = os.stat(path, follow_symlinks=False)
    if stat.S_ISLNK(info.st_mode):
        raise DomainAuditError("database symlinks are not accepted")
    if not stat.S_ISREG(info.st_mode):
        raise DomainAuditError("database path is not a regular file")
    return info.st_dev, info.st_ino


def _open_read_only(database):
    raw_path = str(database)
    if raw_path == ":memory:":
        raise DomainAuditError("a persistent SQLite file is required")

    path = Path(database)

    connection = None
    try:
        # Inspect the caller's exact path without following a symlink before
        # resolving it. Comparing only the resolved target would accept a
        # symlink substituted between an earlier is_symlink() check and
        # resolve(strict=True).
        identity_before = _file_identity(path)
        resolved = path.resolve(strict=True)
        if _file_identity(resolved) != identity_before:
            raise DomainAuditError("database file identity changed while resolving")
        connection = sqlite3.connect(
            resolved.as_uri() + "?mode=ro",
            uri=True,
            timeout=3,
        )
        # SQLite's Python API does not expose the opened database descriptor.
        # Recheck both names immediately after connect. This is defense in
        # depth, not an atomic TOCTOU-proof open primitive.
        if (
            _file_identity(path) != identity_before
            or _file_identity(resolved) != identity_before
        ):
            raise DomainAuditError("database file identity changed while opening")
        # Foreign-key enforcement is connection-local and defaults to OFF
        # for a fresh SQLite connection. Enable it before query_only and before
        # any transaction so every store integrity audit sees the same runtime
        # enforcement state required by its write path.
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA foreign_keys").fetchone() != (1,):
            raise DomainAuditError("SQLite foreign-key enforcement is unavailable")
        # Do not allow schema expressions to invoke non-innocuous functions
        # during this read-only audit. Keep this connection policy explicit.
        connection.execute("PRAGMA trusted_schema = OFF")
        if connection.execute("PRAGMA trusted_schema").fetchone() != (0,):
            raise DomainAuditError("SQLite trusted-schema isolation is unavailable")
        connection.execute("PRAGMA query_only = ON")
        return connection
    except DomainAuditError:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
        raise
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass
        raise DomainAuditError("database cannot be opened read-only") from exc


def _audit_existing_store(store_type, connection):
    # Constructors execute CREATE TABLE/INDEX IF NOT EXISTS and commit. Bypass
    # them deliberately: the audit must never initialize or migrate a database.
    store = object.__new__(store_type)
    store.db = connection
    return store.verify_integrity()



def _open_audit_snapshot(database):
    """Copy a verified read-only source into a private in-memory snapshot.

    Store verifiers own their own read transactions and reject ambient ones.
    A SQLite backup provides one stable database image without forcing those
    verifiers to share a transaction they do not own.
    """
    source = _open_read_only(database)
    snapshot = None
    try:
        snapshot = sqlite3.connect(":memory:", isolation_level=None)
        source.backup(snapshot)
        snapshot.execute("PRAGMA foreign_keys = ON")
        if snapshot.execute("PRAGMA foreign_keys").fetchone() != (1,):
            raise DomainAuditError("SQLite foreign-key enforcement is unavailable")
        snapshot.execute("PRAGMA trusted_schema = OFF")
        if snapshot.execute("PRAGMA trusted_schema").fetchone() != (0,):
            raise DomainAuditError("SQLite trusted-schema isolation is unavailable")
        snapshot.execute("PRAGMA query_only = ON")
        return snapshot
    except sqlite3.Error as exc:
        if snapshot is not None:
            try:
                snapshot.close()
            except Exception:
                pass
        raise DomainAuditError("database cannot be copied into audit snapshot") from exc
    except Exception:
        if snapshot is not None:
            try:
                snapshot.close()
            except Exception:
                pass
        raise
    finally:
        # Capture the exception already unwinding through this finally block
        # before entering the close handler. sys.exc_info() inside that handler
        # would describe the close exception itself, not the earlier failure.
        import sys
        active_error = sys.exc_info()[0]
        try:
            source.close()
        except Exception as exc:
            if snapshot is not None:
                try:
                    snapshot.close()
                except Exception:
                    pass
            if active_error is None:
                raise DomainAuditError(
                    "SQLite domain connection could not be closed"
                ) from exc

def inspect_domain_database(database):
    """Audit only domain stores whose complete schemas already exist.

    A partial store schema is an error. A database with none of these domain
    stores is reported explicitly rather than silently treated as audited.
    """
    # Build one private SQLite backup image. Store verifiers own their
    # read transactions and reject ambient transactions, so do not wrap them
    # in a caller-owned BEGIN on the source connection.
    connection = _open_audit_snapshot(database)
    try:
        quick_check = connection.execute("PRAGMA quick_check").fetchall()
        if quick_check != [("ok",)]:
            raise DomainAuditError("SQLite quick_check failed")

        if connection.execute("PRAGMA foreign_key_check").fetchall():
            raise DomainAuditError("SQLite foreign-key check failed")

        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }

        _validate_ordered_domain_indexes(connection, tables)

        # Reject schema extensions that could silently mutate domain rows
        # during writes performed by another connection or service.
        _reject_domain_triggers(connection, tables)

        # The quest- prefix is reserved by SqliteQuestInventoryAwardStore.
        # If such an inventory mutation exists, its award table must exist too.
        if ("inventory_mutations" in tables
                and "quest_inventory_awards" not in tables):
            reserved_count = connection.execute(
                """SELECT COUNT(*) FROM inventory_mutations
                   WHERE substr(request_id, 1, 6) = 'quest-'"""
            ).fetchone()[0]
            if reserved_count:
                raise DomainAuditError(
                    "quest inventory award schema is missing for reserved inventory mutations"
                )

        # quest_award_keys is an optional extension owned by the reward
        # ledger, not a standalone domain store. Never silently classify a
        # database containing this linkage table as unaudited/no-domain.
        if "quest_award_keys" in tables and not {
            "reward_balances", "reward_receipts"
        }.issubset(tables):
            raise DomainAuditError(
                "quest_award_keys requires complete reward ledger schema"
            )

        # Quest awards are linked to the inventory mutation receipt created in
        # the same transaction. Never report them as audited without that full
        # inventory schema being present.
        if "quest_inventory_awards" in tables and not {
            "inventory_snapshots", "inventory_items", "inventory_mutations"
        }.issubset(tables):
            raise DomainAuditError(
                "quest_inventory_awards requires complete inventory schema"
            )

        shop_reserved_mutations = 0
        for table in ("player_state_mutations", "inventory_mutations"):
            if table in tables:
                shop_reserved_mutations += connection.execute(
                    f"""SELECT COUNT(*) FROM {table}
                        WHERE substr(request_id, 1, 5) = 'shop-'"""
                ).fetchone()[0]

        shop_active = (
            "shop_purchase_receipts" in tables or shop_reserved_mutations > 0
        )
        shop_required_tables = {
            "shop_purchase_receipts",
            "player_state_snapshots",
            "player_state_mutations",
            "inventory_snapshots",
            "inventory_items",
            "inventory_mutations",
        }
        if shop_active and not shop_required_tables.issubset(tables):
            if "shop_purchase_receipts" not in tables:
                raise DomainAuditError(
                    "shop receipt schema is missing for reserved shop mutations"
                )
            raise DomainAuditError("shop schema is incomplete")

        audits = {}
        for name, store_type, required_tables in _STORE_SPECS:
            present = required_tables & tables
            if not present:
                continue
            if present != required_tables:
                raise DomainAuditError(name + " schema is incomplete")
            try:
                audits[name] = _audit_existing_store(store_type, connection)
            except (sqlite3.Error, TypeError, ValueError) as exc:
                raise DomainAuditError(name + " integrity audit failed") from exc

        if shop_active:
            try:
                audits["shop"] = _audit_existing_store(
                    SqliteShopStore, connection
                )
            except (sqlite3.Error, TypeError, ValueError) as exc:
                raise DomainAuditError("shop integrity audit failed") from exc

        result = {
            "status": "ok" if audits else "no_domain_stores",
            "sqlite_integrity": "ok",
            "foreign_key_violations": 0,
            "audits": audits,
        }
    except DomainAuditError:
        try:
            connection.close()
        except Exception:
            pass
        raise
    except sqlite3.Error as exc:
        try:
            connection.close()
        except Exception:
            pass
        raise DomainAuditError("SQLite domain inspection failed") from exc
    except Exception:
        try:
            connection.close()
        except Exception:
            pass
        raise

    try:
        connection.close()
    except (sqlite3.Error, RuntimeError) as exc:
        raise DomainAuditError("SQLite domain connection could not be closed") from exc
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="existing SQLite database")
    args = parser.parse_args(argv)

    try:
        result = inspect_domain_database(args.db)
    except DomainAuditError as exc:
        print(json.dumps({"status": "blocked", "reason": str(exc)}, sort_keys=True))
        return 2

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
