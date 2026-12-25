"""Session-authorized facade for the synthetic SQLite map-position store.

This is a local server-domain integration only. It is NOT the AOW APK login
protocol and does not establish original-game character, map or movement
semantics. Every operation holds BEGIN IMMEDIATE across session resolution,
character ownership and map persistence so revocation cannot race a protected
operation. Session tokens must only be issued after trusted account
authentication. No HTTP route is registered here; ownership transfer is not
supported.
"""
import sqlite3
from dataclasses import dataclass

from server.sqlite_authorized_transaction import authorized_character_transaction
from server.sqlite_character_authorizer import (
    SqliteCharacterAuthorizer,
    require_character_schema,
)
from server.sqlite_map_capacity_store import (
    MapCapacityStoreError,
    SqliteMapCapacityStore,
)
from server.sqlite_map_position_store import (
    MapPositionMutation,
    SqliteMapPositionStore,
)
from server.sqlite_session_store import SqliteSessionStore
from server.synthetic_map_position import MapPosition


@dataclass(frozen=True)
class AuthorizedMapOccupancySnapshot:
    """Private synthetic occupancy summary for an authorized map member."""

    map_id: int
    capacity: int
    occupancy: int


@dataclass(frozen=True)
class AuthorizedCurrentMapSnapshot:
    """Atomic synthetic position plus optional occupancy read model."""

    position: MapPosition
    occupancy: AuthorizedMapOccupancySnapshot | None


class SqliteAuthorizedMapService:
    """Authorize map operations and keep optional durable capacity projections."""

    def __init__(self, connection: sqlite3.Connection, *,
                 ttl_seconds: int = 900, clock=None, map_capacities=None):
        if type(connection) is not sqlite3.Connection:
            raise TypeError("sqlite connection required")
        if connection.in_transaction:
            raise ValueError("connection must not have an active transaction")
        if map_capacities is not None and type(map_capacities) is not dict:
            raise ValueError("map capacities must be a built-in dictionary")
        require_character_schema(connection)
        self.db = connection
        self.sessions = SqliteSessionStore(
            connection, ttl_seconds=ttl_seconds, clock=clock
        )
        self.authorizer = SqliteCharacterAuthorizer(connection, self.sessions)
        self.positions = SqliteMapPositionStore(connection)
        self.capacities = SqliteMapCapacityStore(connection)
        if map_capacities:
            # Startup configuration is one transaction. Each store call uses a
            # savepoint, so one invalid map cannot leave a partial configuration.
            self.db.execute("BEGIN IMMEDIATE")
            try:
                for map_id, capacity in map_capacities.items():
                    self.capacities.configure_map(map_id, capacity)
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise

    def configure_map_capacity(self, map_id: int, capacity: int) -> int:
        """Trusted local administration only; no player-facing route is exposed."""
        return self.capacities.configure_map(map_id, capacity)

    def _reconcile_capacity(self, character_id: str) -> None:
        current = self.positions.get(character_id)
        self.capacities.reconcile(character_id, current.map_id)

    def create_position(self, token: str, character_id: int) -> MapPosition:
        """Create the initial unplaced snapshot atomically with authorization."""
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            return self.positions.create(owned_id)

    def get_position(self, token: str, character_id: int) -> MapPosition:
        """Read a position while holding the authorization transaction."""
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            return self.positions.get(owned_id)

    def enter(self, token: str, character_id: int, request_id: str,
              expected_revision: int, map_id: int, x: int, y: int
              ) -> MapPositionMutation:
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            result = self.positions.enter(
                owned_id, request_id, expected_revision, map_id, x, y
            )
            self._reconcile_capacity(owned_id)
            return result

    def move(self, token: str, character_id: int, request_id: str,
             expected_revision: int, map_id: int, x: int, y: int
             ) -> MapPositionMutation:
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            result = self.positions.move(
                owned_id, request_id, expected_revision, map_id, x, y
            )
            self._reconcile_capacity(owned_id)
            return result

    def move_validated(
        self, token: str, character_id: int, request_id: str,
        expected_revision: int, map_id: int, x: int, y: int, *,
        max_speed, elapsed_seconds, epsilon=1e-6,
    ) -> MapPositionMutation:
        """Apply caller-policy-limited synthetic movement under authorization.

        elapsed_seconds must be measured by a trusted server-side monotonic
        clock. Never pass a client timestamp or client-reported duration here.
        Coordinate units and speed policy are synthetic configuration, not AOW
        movement semantics. This facade exposes no network route.
        """
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            result = self.positions.move_validated(
                owned_id, request_id, expected_revision, map_id, x, y,
                max_speed=max_speed, elapsed_seconds=elapsed_seconds,
                epsilon=epsilon,
            )
            self._reconcile_capacity(owned_id)
            return result
    def leave(self, token: str, character_id: int, request_id: str,
              expected_revision: int, map_id: int
              ) -> MapPositionMutation:
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            result = self.positions.leave(
                owned_id, request_id, expected_revision, map_id
            )
            self._reconcile_capacity(owned_id)
            return result

    def get_current_occupancy_snapshot(
        self, token: str, character_id: int
    ) -> AuthorizedMapOccupancySnapshot | None:
        """Read occupancy for the character's current map without a map ID.

        Position, session ownership and capacity membership are resolved in
        the same authorization transaction. An unplaced character or a map
        without configured capacity has no occupancy summary.
        """
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            position = self.positions.get(owned_id)
            if position.map_id is None:
                return None
            snapshot = self.capacities.snapshot(position.map_id)
            if snapshot is None:
                return None
            members = snapshot["members"]
            if owned_id not in members:
                raise MapCapacityStoreError(
                    "current character is missing from map capacity membership"
                )
            return AuthorizedMapOccupancySnapshot(
                map_id=position.map_id,
                capacity=snapshot["capacity"],
                occupancy=len(members),
            )

    def get_occupancy_snapshot(
        self, token: str, character_id: int, map_id: int
    ) -> AuthorizedMapOccupancySnapshot | None:
        """Read an authorized character's current map occupancy summary.

        The session check, current-position check and capacity projection read
        share one write transaction. Unconfigured maps return None. A caller
        cannot query another map or receive the member identifiers of other
        players through this summary.
        """
        if type(map_id) is not int or not 0 <= map_id < 2**31:
            raise ValueError("invalid map id")
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            position = self.positions.get(owned_id)
            if position.map_id != map_id:
                raise MapCapacityStoreError(
                    "character is not currently in the requested map"
                )
            snapshot = self.capacities.snapshot(map_id)
            if snapshot is None:
                return None
            members = snapshot["members"]
            if owned_id not in members:
                raise MapCapacityStoreError(
                    "current character is missing from map capacity membership"
                )
            return AuthorizedMapOccupancySnapshot(
                map_id=map_id,
                capacity=snapshot["capacity"],
                occupancy=len(members),
            )

    def get_current_map_snapshot(
        self, token: str, character_id: int
    ) -> AuthorizedCurrentMapSnapshot:
        """Read position and optional occupancy under one authorization lock.

        Consumers that need coordinates and occupancy together must use this
        method rather than composing separate reads that could observe two
        different map revisions. This remains a synthetic local read model.
        """
        with authorized_character_transaction(
            self.db, self.authorizer, token, character_id
        ) as owned_id:
            position = self.positions.get(owned_id)
            occupancy = None
            if position.map_id is not None:
                snapshot = self.capacities.snapshot(position.map_id)
                if snapshot is not None:
                    members = snapshot["members"]
                    if owned_id not in members:
                        raise MapCapacityStoreError(
                            "current character is missing from map capacity membership"
                        )
                    occupancy = AuthorizedMapOccupancySnapshot(
                        map_id=position.map_id,
                        capacity=snapshot["capacity"],
                        occupancy=len(members),
                    )
            return AuthorizedCurrentMapSnapshot(
                position=position, occupancy=occupancy
            )

