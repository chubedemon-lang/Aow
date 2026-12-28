"""Trusted-clock composition for synthetic authorized map movement.

This coordinator deliberately accepts no client timestamp or elapsed interval.
It is a local server-domain helper, not an AOW movement or wire contract.
"""
import hashlib
import threading

from server.monotonic_movement_clock import (
    MonotonicMovementClock,
    MovementClockClosedError,
)
from server.sessions import SessionError
from server.sqlite_authorized_map_position_service import (
    SqliteAuthorizedMapPositionService,
)


class MovementBaselineRequired(SessionError):
    """A character needs a trusted server-time baseline before moving."""


class AuthorizedMovementCoordinator:
    """Compose ownership checks, monotonic timing and durable validated moves.

    Call prime() after a successful map join. Call forget() on disconnect or
    terminal session teardown. A rejected move still consumes its time sample,
    preventing a retry from reusing elapsed time accumulated before rejection.
    """

    def __init__(self, service, *, clock=None):
        if type(service) is not SqliteAuthorizedMapPositionService:
            raise TypeError("authorized map-position service required")
        if clock is not None and type(clock) is not MonotonicMovementClock:
            raise TypeError("MonotonicMovementClock required")
        self.service = service
        self.clock = clock if clock is not None else MonotonicMovementClock()
        # Serialize coordinator operations with terminal shutdown. The clock's
        # own lock protects samples, while this lock also covers durable writes.
        self._lifecycle_lock = threading.RLock()
        self._closed = False

    def _ensure_open(self):
        """Reject work before consulting services after terminal shutdown."""
        if self._closed:
            raise MovementClockClosedError("movement coordinator is closed")

    @staticmethod
    def _key(token, character_id):
        if type(token) is not str or not token or len(token) > 512:
            raise SessionError("invalid session")
        if type(character_id) is not int or not 1 <= character_id <= 2**63 - 1:
            raise SessionError("invalid character")
        # Hash the bearer token so secrets are never retained in clock keys.
        # Session scoping prevents an old disconnect from clearing a newer
        # session's baseline for the same character.
        token_key = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return "session:" + token_key + ":character:" + str(character_id)

    def prime(self, token, character_id):
        """Authorize and read current position, then establish a fresh baseline."""
        with self._lifecycle_lock:
            self._ensure_open()
            position = self.service.get_position(token, character_id)
            key = self._key(token, character_id)
            self.clock.forget(key)
            self.clock.sample(key)
            return position

    def move(
        self, token, character_id, request_id, expected_revision,
        map_id, x, y, *, max_speed, epsilon=1e-6,
    ):
        """Persist a speed-validated move using only trusted monotonic time."""
        with self._lifecycle_lock:
            self._ensure_open()
            key = self._key(token, character_id)
            # Authorize before touching timing state; the mutation re-authorizes
            # under its own BEGIN IMMEDIATE transaction to close revocation races.
            self.service.get_position(token, character_id)
            elapsed = self.clock.sample(key)
            if elapsed is None:
                raise MovementBaselineRequired(
                    "prime movement timing after map entry before moving"
                )
            return self.service.move_validated(
                token, character_id, request_id, expected_revision,
                map_id, x, y, max_speed=max_speed, elapsed_seconds=elapsed,
                epsilon=epsilon,
            )

    def leave_map(self, token, character_id, request_id, expected_revision, map_id):
        """Leave the current map and discard its timing baseline on success.

        The lifecycle lock serializes this durable write against close().
        """
        with self._lifecycle_lock:
            self._ensure_open()
            if self.clock.closed:
                raise MovementClockClosedError("movement clock is closed")
            result = self.service.leave_map(
                token, character_id, request_id, expected_revision, map_id
            )
            self.clock.forget(self._key(token, character_id))
            return result

    def forget(self, token, character_id):
        """Release only this session's baseline, including after revocation.

        The token is hashed before becoming a clock key and is never retained
        or exposed by the coordinator.
        """
        with self._lifecycle_lock:
            return self.clock.forget(self._key(token, character_id))

    def close(self):
        """Stop coordinator operations and release every retained baseline.

        close() waits for an operation already holding the lifecycle lock to
        finish. Once it returns, later prime/move/leave calls are rejected by
        the closed clock before any durable mutation can occur.
        """
        with self._lifecycle_lock:
            if self._closed:
                return 0
            self._closed = True
            return self.clock.close()
