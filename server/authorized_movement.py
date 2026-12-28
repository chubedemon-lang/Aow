"""Trusted-clock composition for synthetic authorized map movement.

This coordinator deliberately accepts no client timestamp or elapsed interval.
It is a local server-domain helper, not an AOW movement or wire contract.
"""
import hashlib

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

        Once terminal shutdown closes the clock, reject the operation before
        changing durable map state. The host must still stop dispatching work
        before close() to serialize shutdown with in-flight service calls.
        """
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
        return self.clock.forget(self._key(token, character_id))

    def close(self):
        """Permanently stop movement timing and release every retained baseline.

        The host must stop dispatching movement work before calling close().
        This is intended for terminal server shutdown, not ordinary disconnect;
        per-session disconnects should continue to call forget().
        """
        return self.clock.close()
