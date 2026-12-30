"""Durable synthetic map positions; not an AOW map or movement contract.

Map identifiers, coordinate units and transition rules are caller-supplied
synthetic values. Each transition is revision-guarded and has a durable,
idempotent receipt. This store does not authenticate character ownership.
"""
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable

from server.movement_validation import MovementValidator, Position as MovementPosition
from server.synthetic_map_position import MapPosition, MapPositionError, Position


_MAX_REVISION = 2**63 - 1
_MAX_MAP_ID = 2**31 - 1

_MAP_POSITION_SNAPSHOT_COLUMNS = {
    "character_id": ("TEXT", 0, 1, None),
    "map_id": ("INTEGER", 0, 0, None),
    "x": ("INTEGER", 0, 0, None),
    "y": ("INTEGER", 0, 0, None),
    "revision": ("INTEGER", 1, 0, None),
}
_MAP_POSITION_MUTATION_COLUMNS = {
    "request_id": ("TEXT", 0, 1, None),
    "character_id": ("TEXT", 1, 0, None),
    "expected_revision": ("INTEGER", 1, 0, None),
    "payload_json": ("TEXT", 1, 0, None),
    "result_json": ("TEXT", 1, 0, None),
    "result_revision": ("INTEGER", 1, 0, None),
}


class MapPositionStoreError(ValueError):
    """Invalid or inconsistent synthetic map-position state."""


class MapPositionNotFound(MapPositionStoreError):
    """No map-position snapshot exists for the character."""


class MapPositionAlreadyExists(MapPositionStoreError):
    """A map-position snapshot already exists for the character."""


class MapPositionRevisionConflict(MapPositionStoreError):
    """The expected map-position revision is stale."""


class MapPositionOperationConflict(MapPositionStoreError):
    """An idempotency key was reused for a different transition."""


@dataclass(frozen=True)
class MapPositionMutation:
    snapshot: MapPosition
    replayed: bool


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ValueError("non-finite JSON constant")


def _load_json_object(raw, label, max_chars):
    if type(raw) is not str or len(raw) > max_chars:
        raise MapPositionStoreError("invalid " + label)
    try:
        value = json.loads(
            raw,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_json_constant,
        )
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise MapPositionStoreError("invalid " + label) from exc
    if type(value) is not dict:
        raise MapPositionStoreError("invalid " + label)
    return value


class SqliteMapPositionStore:
    """SQLite-backed synthetic map position snapshots.

    Standalone transitions and their receipts commit in one BEGIN IMMEDIATE
    transaction. Request identifiers share one database-wide namespace across
    characters and operation kinds, so a retry cannot cross from an ordinary
    move into a validated move (or another transition) and inherit its receipt.
    If a caller transaction is active, each create/transition uses a savepoint
    so failure rolls back only that operation; the caller retains ownership of
    the outer commit or rollback. Construction requires an idle connection.
    """

    def __init__(self, connection: sqlite3.Connection):
        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("sqlite connection required")
        if connection.in_transaction:
            raise ValueError("connection must not have an active transaction")
        if connection.execute("PRAGMA query_only").fetchone() != (0,):
            raise MapPositionStoreError(
                "read-only connection cannot initialize map-position store"
            )
        self.db = connection
        self.db.execute("PRAGMA busy_timeout = 10000")
        self.db.execute("PRAGMA foreign_keys = ON")
        try:
            # Bootstrap and schema verification are one transaction. A
            # pre-existing incompatible object must not leave newly-created
            # tables or indexes behind.
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute(
                """CREATE TABLE IF NOT EXISTS map_position_snapshots (
                    character_id TEXT PRIMARY KEY
                        CHECK(length(character_id) BETWEEN 1 AND 128),
                    map_id INTEGER,
                    x INTEGER,
                    y INTEGER,
                    revision INTEGER NOT NULL
                        CHECK(revision BETWEEN 0 AND 9223372036854775807),
                    CHECK(
                        (map_id IS NULL AND x IS NULL AND y IS NULL)
                        OR
                        (map_id IS NOT NULL AND x IS NOT NULL AND y IS NOT NULL
                         AND map_id BETWEEN 0 AND 2147483647
                         AND x BETWEEN -2147483648 AND 2147483647
                         AND y BETWEEN -2147483648 AND 2147483647)
                    )
                )"""
            )
            self.db.execute(
                """CREATE TABLE IF NOT EXISTS map_position_mutations (
                    request_id TEXT PRIMARY KEY
                        CHECK(length(request_id) BETWEEN 1 AND 128),
                    character_id TEXT NOT NULL,
                    expected_revision INTEGER NOT NULL CHECK(expected_revision >= 0),
                    payload_json TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    result_revision INTEGER NOT NULL CHECK(result_revision > 0),
                    FOREIGN KEY(character_id)
                        REFERENCES map_position_snapshots(character_id)
                        ON DELETE CASCADE
                )"""
            )
            self.db.execute(
                "CREATE INDEX IF NOT EXISTS map_position_mutations_character "
                "ON map_position_mutations(character_id, result_revision)"
            )
            self._validate_schema()
            self.db.commit()
        except BaseException:
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def _validate_table_columns(self, table_name, expected_columns):
        """Require an exact persisted column signature for a known table."""
        if type(table_name) is not str or table_name not in {
            "map_position_snapshots", "map_position_mutations"
        }:
            raise MapPositionStoreError("invalid map-position table selector")
        table = self.db.execute(
            "SELECT type FROM sqlite_master WHERE name=?", (table_name,)
        ).fetchone()
        if table != ("table",):
            raise MapPositionStoreError("incompatible map-position table")
        rows = self.db.execute(
            "PRAGMA table_info(" + table_name + ")"
        ).fetchall()
        actual_columns = {
            row[1]: (
                str(row[2]).strip().upper(), int(row[3]), int(row[5]), row[4]
            )
            for row in rows
        }
        if len(rows) != len(expected_columns) or actual_columns != expected_columns:
            raise MapPositionStoreError("incompatible map-position schema")

    def _validate_no_triggers(self):
        """Reject undeclared persistent and connection-local map triggers."""
        tables = ("map_position_snapshots", "map_position_mutations")
        placeholders = ", ".join("?" for _ in tables)
        triggers = self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger' "
            "AND tbl_name IN (" + placeholders + ") "
            "UNION ALL "
            "SELECT name FROM sqlite_temp_master WHERE type='trigger' "
            "AND tbl_name IN (" + placeholders + ")",
            tables + tables,
        ).fetchall()
        if triggers:
            raise MapPositionStoreError("unexpected map-position trigger")

    def _validate_schema(self):
        """Validate persisted layouts, ownership FK and mutation index."""
        self._validate_no_triggers()
        self._validate_table_columns(
            "map_position_snapshots", _MAP_POSITION_SNAPSHOT_COLUMNS
        )
        self._validate_table_columns(
            "map_position_mutations", _MAP_POSITION_MUTATION_COLUMNS
        )
        if self.db.execute(
            "PRAGMA foreign_key_list(map_position_snapshots)"
        ).fetchall():
            raise MapPositionStoreError("unexpected map-position snapshot foreign key")
        foreign_keys = self.db.execute(
            "PRAGMA foreign_key_list(map_position_mutations)"
        ).fetchall()
        actual_foreign_keys = tuple(
            (row[2], row[3], row[4], row[5], row[6], row[7])
            for row in foreign_keys
        )
        expected_foreign_keys = ((
            "map_position_snapshots", "character_id", "character_id",
            "NO ACTION", "CASCADE", "NONE",
        ),)
        if actual_foreign_keys != expected_foreign_keys:
            raise MapPositionStoreError("incompatible map-position ownership foreign key")

        index_object = self.db.execute(
            "SELECT type, tbl_name FROM sqlite_master "
            "WHERE name='map_position_mutations_character'"
        ).fetchone()
        if index_object != ("index", "map_position_mutations"):
            raise MapPositionStoreError("incompatible map-position mutation index")
        indexes = [
            row for row in self.db.execute(
                "PRAGMA index_list(map_position_mutations)"
            ).fetchall()
            if row[1] == "map_position_mutations_character"
        ]
        if (
            len(indexes) != 1
            or int(indexes[0][2]) != 0
            or indexes[0][3] != "c"
            or (len(indexes[0]) > 4 and int(indexes[0][4]) != 0)
        ):
            raise MapPositionStoreError("incompatible map-position mutation index")
        indexed_columns = tuple(
            row[2] for row in self.db.execute(
                "PRAGMA index_info(map_position_mutations_character)"
            ).fetchall()
        )
        if indexed_columns != ("character_id", "result_revision"):
            raise MapPositionStoreError("incompatible map-position mutation index")
        self._validate_persisted_constraints()

    def _validate_persisted_constraints(self):
        """Require the store's CHECK constraints to be active and side-effect free."""
        check_setting = self.db.execute(
            "PRAGMA ignore_check_constraints"
        ).fetchone()
        if check_setting != (0,):
            raise MapPositionStoreError("SQLite CHECK constraints are disabled")

        definitions = dict(self.db.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='table' "
            "AND name IN (?, ?)",
            ("map_position_snapshots", "map_position_mutations"),
        ).fetchall())
        if set(definitions) != {
            "map_position_snapshots", "map_position_mutations"
        } or any(type(sql) is not str for sql in definitions.values()):
            raise MapPositionStoreError("incompatible map-position table definitions")

        probe = sqlite3.connect(":memory:", isolation_level=None)
        try:
            probe.execute("PRAGMA foreign_keys = ON")
            try:
                probe.execute(definitions["map_position_snapshots"])
                probe.execute(definitions["map_position_mutations"])
                probe.execute(
                    "INSERT INTO map_position_snapshots "
                    "(character_id, map_id, x, y, revision) "
                    "VALUES (?, NULL, NULL, NULL, 0)",
                    ("constraint-probe-owner",),
                )
            except sqlite3.Error as exc:
                raise MapPositionStoreError(
                    "map-position table definitions cannot be probed"
                ) from exc

            def require_check_rejection(statement, parameters):
                probe.execute("SAVEPOINT map_position_check_probe")
                try:
                    probe.execute(statement, parameters)
                except sqlite3.IntegrityError:
                    probe.execute("ROLLBACK TO map_position_check_probe")
                    probe.execute("RELEASE map_position_check_probe")
                    return
                except sqlite3.Error as exc:
                    probe.execute("ROLLBACK TO map_position_check_probe")
                    probe.execute("RELEASE map_position_check_probe")
                    raise MapPositionStoreError(
                        "map-position CHECK constraint probe failed"
                    ) from exc
                probe.execute("ROLLBACK TO map_position_check_probe")
                probe.execute("RELEASE map_position_check_probe")
                raise MapPositionStoreError(
                    "missing required map-position CHECK constraint"
                )

            snapshot_insert = (
                "INSERT INTO map_position_snapshots "
                "(character_id, map_id, x, y, revision) VALUES (?, ?, ?, ?, ?)"
            )
            snapshot_cases = (
                ("", None, None, None, 0),
                ("x" * 129, None, None, None, 0),
                ("negative-revision", None, None, None, -1),
                ("partial-unplaced-x", None, 0, None, 0),
                ("partial-unplaced-y", None, None, 0, 0),
                ("partial-placed-x", 0, None, 0, 0),
                ("partial-placed-y", 0, 0, None, 0),
                ("negative-map", -1, 0, 0, 0),
                ("oversized-map", 2**31, 0, 0, 0),
                ("negative-x", 0, -(2**31) - 1, 0, 0),
                ("oversized-x", 0, 2**31, 0, 0),
                ("negative-y", 0, 0, -(2**31) - 1, 0),
                ("oversized-y", 0, 0, 2**31, 0),
            )
            for parameters in snapshot_cases:
                require_check_rejection(snapshot_insert, parameters)

            mutation_insert = (
                "INSERT INTO map_position_mutations "
                "(request_id, character_id, expected_revision, payload_json, "
                "result_json, result_revision) VALUES (?, ?, ?, ?, ?, ?)"
            )
            mutation_cases = (
                ("", "constraint-probe-owner", 0, "{}", "{}", 1),
                ("x" * 129, "constraint-probe-owner", 0, "{}", "{}", 1),
                ("negative-expected", "constraint-probe-owner", -1, "{}", "{}", 1),
                ("zero-result", "constraint-probe-owner", 0, "{}", "{}", 0),
            )
            for parameters in mutation_cases:
                require_check_rejection(mutation_insert, parameters)
        finally:
            probe.close()

    def _validate_runtime_constraints(self):
        """Fail closed if SQLite enforcement or map triggers changed after bootstrap."""
        self._validate_no_triggers()
        if self.db.execute("PRAGMA foreign_keys").fetchone() != (1,):
            raise MapPositionStoreError("SQLite foreign keys are disabled")
        if self.db.execute("PRAGMA ignore_check_constraints").fetchone() != (0,):
            raise MapPositionStoreError("SQLite CHECK constraints are disabled")

    @staticmethod
    def _character_id(value):
        if (type(value) is not str or not value
                or len(value) > 128 or value != value.strip()):
            raise MapPositionStoreError("invalid character identifier")
        return value

    @staticmethod
    def _request_id(value):
        if (type(value) is not str or not value
                or len(value) > 128 or value != value.strip()):
            raise MapPositionStoreError("invalid request identifier")
        return value

    @staticmethod
    def _expected_revision(value):
        if type(value) is not int or not 0 <= value < _MAX_REVISION:
            raise MapPositionStoreError("invalid expected revision")
        return value

    @staticmethod
    def _map_id(value):
        if type(value) is not int or not 0 <= value <= _MAX_MAP_ID:
            raise MapPositionStoreError("invalid map identifier")
        return value

    @staticmethod
    def _position(x, y):
        try:
            return Position(x, y)
        except MapPositionError as exc:
            raise MapPositionStoreError("invalid position") from exc

    @staticmethod
    def _snapshot(row):
        map_id, x, y, revision = row
        if type(revision) is not int or not 0 <= revision <= _MAX_REVISION:
            raise MapPositionStoreError("invalid stored map revision")
        if map_id is None:
            if x is not None or y is not None:
                raise MapPositionStoreError("inconsistent unplaced snapshot")
            return MapPosition(revision=revision)
        if type(map_id) is not int or not 0 <= map_id <= _MAX_MAP_ID:
            raise MapPositionStoreError("invalid stored map identifier")
        try:
            return MapPosition(
                map_id=map_id,
                position=Position(x, y),
                revision=revision,
            )
        except MapPositionError as exc:
            raise MapPositionStoreError("invalid stored map position") from exc

    @staticmethod
    def _encode_snapshot(snapshot):
        return json.dumps(
            {
                "map_id": snapshot.map_id,
                "x": None if snapshot.position is None else snapshot.position.x,
                "y": None if snapshot.position is None else snapshot.position.y,
                "revision": snapshot.revision,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )

    @staticmethod
    def _decode_snapshot(raw):
        value = _load_json_object(raw, "map-position receipt snapshot", 1024)
        if set(value) != {"map_id", "x", "y", "revision"}:
            raise MapPositionStoreError("invalid map-position receipt snapshot")
        map_id, x, y, revision = (
            value["map_id"], value["x"], value["y"], value["revision"]
        )
        if type(revision) is not int or not 0 <= revision <= _MAX_REVISION:
            raise MapPositionStoreError("invalid receipt revision")
        if map_id is None:
            if x is not None or y is not None:
                raise MapPositionStoreError("inconsistent unplaced receipt")
            return MapPosition(revision=revision)
        if type(map_id) is not int or not 0 <= map_id <= _MAX_MAP_ID:
            raise MapPositionStoreError("invalid receipt map identifier")
        try:
            position = Position(x, y)
            return MapPosition(map_id=map_id, position=position, revision=revision)
        except MapPositionError as exc:
            raise MapPositionStoreError("invalid receipt position") from exc

    def verify_integrity(self) -> dict:
        """Audit all map rows in one consistent, read-only SQLite snapshot.

        The connection must be idle. The method owns a deferred read
        transaction and always rolls it back, including when validation fails.
        This is a local persistence check, not evidence of AOW map semantics.
        """
        if self.db.in_transaction:
            raise ValueError("connection must not have an active transaction")
        self.db.execute("BEGIN")
        try:
            self._validate_runtime_constraints()
            return self._verify_integrity_snapshot()
        finally:
            if self.db.in_transaction:
                self.db.rollback()

    def _verify_integrity_snapshot(self) -> dict:
        """Run the audit while verify_integrity owns the read snapshot."""
        quick_check = self.db.execute("PRAGMA quick_check").fetchall()
        if quick_check != [("ok",)]:
            raise MapPositionStoreError("SQLite quick_check failed")

        # The schema may have drifted after construction. Revalidate it inside
        # this read snapshot so the audit never trusts stale constructor state.
        self._validate_schema()

        foreign_key_errors = self.db.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()
        if foreign_key_errors:
            raise MapPositionStoreError("map-position foreign key check failed")

        snapshots = {}
        snapshot_rows = self.db.execute(
            """SELECT character_id, map_id, x, y, revision
               FROM map_position_snapshots ORDER BY character_id"""
        )
        # Consume the cursor incrementally; large worlds should not duplicate
        # the complete snapshot table in memory during an integrity audit.
        for character_id, map_id, x, y, revision in snapshot_rows:
            character_id = self._character_id(character_id)
            if character_id in snapshots:
                raise MapPositionStoreError("duplicate character snapshot")
            if type(revision) is not int or not 0 <= revision <= _MAX_REVISION:
                raise MapPositionStoreError("invalid stored map revision")
            if map_id is None:
                if x is not None or y is not None:
                    raise MapPositionStoreError("inconsistent unplaced snapshot")
                snapshot = MapPosition(revision=revision)
            else:
                if type(map_id) is not int or not 0 <= map_id <= _MAX_MAP_ID:
                    raise MapPositionStoreError("invalid stored map identifier")
                try:
                    snapshot = MapPosition(
                        map_id=map_id, position=Position(x, y), revision=revision
                    )
                except MapPositionError as exc:
                    raise MapPositionStoreError("invalid stored map position") from exc
            snapshots[character_id] = snapshot

        replayed = {character_id: MapPosition() for character_id in snapshots}
        mutation_rows = self.db.execute(
            """SELECT request_id, character_id, expected_revision, payload_json,
                      result_json, result_revision
               FROM map_position_mutations
               ORDER BY character_id, result_revision, request_id"""
        )
        # Keep the read cursor on the same snapshot and avoid materializing
        # the full mutation history before replaying it.
        mutation_count = 0

        for (request_id, character_id, expected_revision, payload_json,
             result_json, result_revision) in mutation_rows:
            self._request_id(request_id)
            self._character_id(character_id)
            if character_id not in replayed:
                raise MapPositionStoreError("mutation has no character snapshot")
            if (type(expected_revision) is not int or expected_revision < 0
                    or expected_revision >= _MAX_REVISION
                    or type(result_revision) is not int
                    or result_revision != expected_revision + 1):
                raise MapPositionStoreError("invalid mutation revision chain")

            current = replayed[character_id]
            if current.revision != expected_revision:
                raise MapPositionStoreError("map-position mutation history has a gap")

            payload = _load_json_object(
                payload_json, "map-position mutation payload", 512
            )
            operation = payload.get("operation")
            try:
                if operation == "enter":
                    if set(payload) != {"operation", "map_id", "x", "y"}:
                        raise MapPositionStoreError("invalid enter mutation payload")
                    map_id = self._map_id(payload["map_id"])
                    position = self._position(payload["x"], payload["y"])
                    expected = current.enter(map_id, position)
                elif operation in ("move", "move_validated"):
                    if set(payload) != {"operation", "map_id", "x", "y"}:
                        raise MapPositionStoreError("invalid move mutation payload")
                    map_id = self._map_id(payload["map_id"])
                    if current.map_id != map_id:
                        raise MapPositionStoreError("move history changes map unexpectedly")
                    position = self._position(payload["x"], payload["y"])
                    expected = current.move(position, expected_revision)
                elif operation == "leave":
                    if set(payload) != {"operation", "map_id"}:
                        raise MapPositionStoreError("invalid leave mutation payload")
                    map_id = self._map_id(payload["map_id"])
                    if current.map_id != map_id:
                        raise MapPositionStoreError("leave history changes map unexpectedly")
                    expected = current.leave()
                else:
                    raise MapPositionStoreError("unknown map-position mutation")
            except MapPositionError as exc:
                raise MapPositionStoreError("invalid map-position mutation history") from exc

            recorded = self._decode_snapshot(result_json)
            if recorded.revision != result_revision or recorded != expected:
                raise MapPositionStoreError("map-position receipt does not match history")
            replayed[character_id] = recorded
            mutation_count += 1

        for character_id, snapshot in snapshots.items():
            if replayed[character_id] != snapshot:
                raise MapPositionStoreError("current map snapshot does not match receipts")

        return {"snapshots": len(snapshots), "mutations": mutation_count}

    @contextmanager
    def _write_scope(self, savepoint_name: str):
        """Make one map-position operation atomic within its transaction scope.

        Standalone operations own BEGIN IMMEDIATE/COMMIT. When a caller already
        owns the connection transaction, a private savepoint rolls back only
        this operation on failure and leaves the outer transaction untouched.
        Savepoint names are selected only by internal callsites.
        """
        owns_transaction = not self.db.in_transaction
        if owns_transaction:
            self.db.execute("BEGIN IMMEDIATE")
        else:
            if savepoint_name not in (
                "map_position_create", "map_position_mutate"
            ):
                raise ValueError("invalid map-position savepoint")
            self.db.execute(f"SAVEPOINT {savepoint_name}")
        try:
            self._validate_runtime_constraints()
            yield
            if owns_transaction:
                self.db.commit()
            else:
                self.db.execute(f"RELEASE SAVEPOINT {savepoint_name}")
        except BaseException:
            if owns_transaction:
                self.db.rollback()
            else:
                self.db.execute(f"ROLLBACK TO SAVEPOINT {savepoint_name}")
                self.db.execute(f"RELEASE SAVEPOINT {savepoint_name}")
            raise

    def create(self, character_id: str) -> MapPosition:
        character_id = self._character_id(character_id)
        with self._write_scope("map_position_create"):
            try:
                self.db.execute(
                    """INSERT INTO map_position_snapshots
                       (character_id, map_id, x, y, revision)
                       VALUES (?, NULL, NULL, NULL, 0)""",
                    (character_id,),
                )
            except sqlite3.IntegrityError as exc:
                raise MapPositionAlreadyExists(
                    "map-position snapshot already exists"
                ) from exc
            return MapPosition()

    def get(self, character_id: str) -> MapPosition:
        character_id = self._character_id(character_id)
        row = self.db.execute(
            """SELECT map_id, x, y, revision
               FROM map_position_snapshots WHERE character_id=?""",
            (character_id,),
        ).fetchone()
        if row is None:
            raise MapPositionNotFound("map-position snapshot not found")
        return self._snapshot(row)

    def _mutate(self, character_id, request_id, expected_revision,
                operation, payload, transition: Callable[[MapPosition], MapPosition]):
        character_id = self._character_id(character_id)
        request_id = self._request_id(request_id)
        expected_revision = self._expected_revision(expected_revision)
        payload_json = json.dumps(
            {"operation": operation, **payload},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        try:
            with self._write_scope("map_position_mutate"):
                previous = self.db.execute(
                    """SELECT character_id, expected_revision, payload_json, result_json
                       FROM map_position_mutations WHERE request_id=?""",
                    (request_id,),
                ).fetchone()
                if previous is not None:
                    if tuple(previous[:3]) != (
                        character_id, expected_revision, payload_json
                    ):
                        raise MapPositionOperationConflict(
                            "request id reused with a different map transition"
                        )
                    snapshot = self._decode_snapshot(previous[3])
                    return MapPositionMutation(snapshot, True)

                row = self.db.execute(
                    """SELECT map_id, x, y, revision
                       FROM map_position_snapshots WHERE character_id=?""",
                    (character_id,),
                ).fetchone()
                if row is None:
                    raise MapPositionNotFound("map-position snapshot not found")
                current = self._snapshot(row)
                if current.revision != expected_revision:
                    raise MapPositionRevisionConflict("stale map-position revision")
                if current.revision >= _MAX_REVISION:
                    raise MapPositionStoreError("map-position revision overflow")

                updated = transition(current)
                if (not isinstance(updated, MapPosition)
                        or updated.revision != current.revision + 1):
                    raise MapPositionStoreError("invalid map-position transition")

                x = None if updated.position is None else updated.position.x
                y = None if updated.position is None else updated.position.y
                cursor = self.db.execute(
                    """UPDATE map_position_snapshots
                       SET map_id=?, x=?, y=?, revision=?
                       WHERE character_id=? AND revision=?""",
                    (updated.map_id, x, y, updated.revision,
                     character_id, current.revision),
                )
                if cursor.rowcount != 1:
                    raise MapPositionRevisionConflict(
                        "map-position changed concurrently"
                    )

                self.db.execute(
                    """INSERT INTO map_position_mutations
                       (request_id, character_id, expected_revision, payload_json,
                        result_json, result_revision)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (request_id, character_id, expected_revision, payload_json,
                     self._encode_snapshot(updated), updated.revision),
                )
                return MapPositionMutation(updated, False)
        except MapPositionError as exc:
            raise MapPositionStoreError(str(exc)) from exc

    def enter(self, character_id: str, request_id: str, expected_revision: int,
              map_id: int, x: int, y: int) -> MapPositionMutation:
        map_id = self._map_id(map_id)
        position = self._position(x, y)
        return self._mutate(
            character_id, request_id, expected_revision, "enter",
            {"map_id": map_id, "x": position.x, "y": position.y},
            lambda current: current.enter(map_id, position),
        )

    def move(self, character_id: str, request_id: str, expected_revision: int,
             map_id: int, x: int, y: int) -> MapPositionMutation:
        map_id = self._map_id(map_id)
        position = self._position(x, y)

        def transition(current):
            if current.map_id != map_id:
                raise MapPositionStoreError("character is not in the expected map")
            return current.move(position, expected_revision)

        return self._mutate(
            character_id, request_id, expected_revision, "move",
            {"map_id": map_id, "x": position.x, "y": position.y},
            transition,
        )

    def move_validated(
        self, character_id: str, request_id: str, expected_revision: int,
        map_id: int, x: int, y: int, *, max_speed, elapsed_seconds,
        epsilon=1e-6,
    ) -> MapPositionMutation:
        """Apply a speed-limited synthetic move inside the durable write scope.

        max_speed is expressed in caller-defined coordinate units per second.
        elapsed_seconds must come from a trusted server-side monotonic clock;
        never accept a client timestamp or client-supplied elapsed interval.
        Validation runs only for a new transition. Its durable operation kind is
        distinct from ordinary moves, so a receipt created by the unvalidated
        path cannot satisfy a validated request (or vice versa). An exact retry
        of the same validated request returns its original receipt without
        re-running the policy check. This does
        not define AOW movement physics or speed limits.
        """
        map_id = self._map_id(map_id)
        position = self._position(x, y)

        def transition(current):
            if current.map_id != map_id or current.position is None:
                raise MapPositionStoreError(
                    "character is not in the expected map"
                )
            validator = MovementValidator(max_speed=max_speed, epsilon=epsilon)
            validator.validate(
                MovementPosition(current.position.x, current.position.y),
                MovementPosition(position.x, position.y),
                elapsed_seconds,
            )
            return current.move(position, expected_revision)

        return self._mutate(
            character_id, request_id, expected_revision, "move_validated",
            {"map_id": map_id, "x": position.x, "y": position.y},
            transition,
        )

    def leave(self, character_id: str, request_id: str, expected_revision: int,
              map_id: int) -> MapPositionMutation:
        map_id = self._map_id(map_id)

        def transition(current):
            if current.map_id != map_id:
                raise MapPositionStoreError("character is not in the expected map")
            return current.leave()

        return self._mutate(
            character_id, request_id, expected_revision, "leave",
            {"map_id": map_id},
            transition,
        )
