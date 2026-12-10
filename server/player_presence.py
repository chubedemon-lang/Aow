"""Thread-safe transport-independent player presence registry.

This is a local domain model only; it does not define AOW packet or map IDs.
"""
from dataclasses import dataclass
from threading import RLock

from server.session_state import Session, SessionState, SessionTransitionError


class PresenceError(ValueError):
    """Player/session ownership or presence invariant violated."""


@dataclass(frozen=True)
class PlayerPresence:
    player_id: str
    session_id: str
    map_id: str | None = None


class PresenceRegistry:
    def __init__(self):
        self._players: dict[str, PlayerPresence] = {}
        self._sessions: dict[str, str] = {}
        # Keep the exact in-process owner so a second Session with copied IDs
        # cannot release another object's presence.
        self._session_objects: dict[str, Session] = {}
        self._lock = RLock()

    def bind(self, session: Session) -> PlayerPresence:
        self._validate_session_type(session)
        with self._lock:
            if session.state != SessionState.AUTHENTICATED or session.player_id is None:
                raise SessionTransitionError("authenticated session required")
            if session.player_id in self._players:
                raise PresenceError("player already connected")
            if session.session_id in self._sessions:
                raise PresenceError("session already bound")
            presence = PlayerPresence(session.player_id, session.session_id)
            self._players[session.player_id] = presence
            self._sessions[session.session_id] = session.player_id
            self._session_objects[session.session_id] = session
            return presence

    def enter_map(self, session: Session, map_id: str) -> PlayerPresence:
        # Validate exact built-in strings before len()/hashing so a str
        # subclass cannot run caller-defined hooks at this state boundary.
        if type(map_id) is not str or not (1 <= len(map_id) <= 128):
            raise ValueError("invalid map_id")
        with self._lock:
            current = self._require_owner(session)
            if session.state != SessionState.IN_WORLD:
                raise SessionTransitionError("world entry required")
            if current.map_id is not None:
                raise PresenceError("leave current map before entering another")
            updated = PlayerPresence(current.player_id, current.session_id, map_id)
            self._players[current.player_id] = updated
            return updated

    def leave_map(self, session: Session) -> PlayerPresence:
        with self._lock:
            current = self._require_owner(session)
            if current.map_id is None:
                raise PresenceError("player not on map")
            updated = PlayerPresence(current.player_id, current.session_id)
            self._players[current.player_id] = updated
            return updated

    def release(self, session: Session) -> None:
        with self._lock:
            # Release is valid both before and after close(); the exact bound
            # Session object remains the owner even after close() clears player_id.
            current = self._require_owner(session)
            self._remove_presence(current)

    def disconnect(self, session: Session) -> None:
        """Atomically close a bound session and remove its presence.

        Call this for registry-managed sessions instead of calling
        Session.close() and PresenceRegistry.release() as separate operations.
        The registry lock prevents another registry operation from observing
        the intermediate closed-but-still-present state.
        """
        with self._lock:
            current = self._require_owner(session)
            session.close()
            self._remove_presence(current)

    def _remove_presence(self, current: PlayerPresence) -> None:
        del self._players[current.player_id]
        del self._sessions[current.session_id]
        del self._session_objects[current.session_id]

    def get(self, player_id: str) -> PlayerPresence | None:
        # This is a public lookup boundary. Reject subclasses before hashing:
        # a str subclass can override __hash__ and execute caller code here.
        if type(player_id) is not str or not (1 <= len(player_id) <= 128):
            return None
        with self._lock:
            return self._players.get(player_id)

    @staticmethod
    def _validate_session_type(session: Session) -> None:
        # Session subclasses can override attribute access and lifecycle methods.
        # Reject them before reading any caller-controlled attributes.
        if type(session) is not Session:
            raise TypeError("exact Session instance required")

    def _require_owner(self, session: Session) -> PlayerPresence:
        self._validate_session_type(session)
        with self._lock:
            player_id = self._sessions.get(session.session_id)
            if player_id is None or self._session_objects.get(session.session_id) is not session:
                raise PresenceError("session does not own player")
            if session.state == SessionState.CLOSED:
                if session.player_id is not None:
                    raise PresenceError("closed session has inconsistent player")
            elif session.player_id != player_id:
                raise PresenceError("session does not own player")
            current = self._players.get(player_id)
            if current is None or current.session_id != session.session_id:
                raise PresenceError("inconsistent ownership")
            return current
