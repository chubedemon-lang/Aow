"""Synthetic session lifecycle tests; not an APK integration test."""
import unittest
from server.session_state import Session, SessionState, SessionTransitionError
from server.player_presence import PresenceRegistry, PresenceError


class HostileString(str):
    def __len__(self):
        raise AssertionError("custom string length hook must not run")


class SessionTests(unittest.TestCase):
    def test_happy_path_and_reentry(self):
        s = Session("connection-1")
        s.authenticate("player-1")
        self.assertEqual(s.state, SessionState.AUTHENTICATED)
        s.enter_world()
        self.assertEqual(s.state, SessionState.IN_WORLD)
        s.leave_world()
        s.enter_world()
        s.close()
        self.assertEqual(s.state, SessionState.CLOSED)
        self.assertIsNone(s.player_id)

    def test_session_id_is_immutable_after_registry_bind(self):
        registry = PresenceRegistry()
        session = Session("stable-id")
        session.authenticate("player-1")
        registry.bind(session)

        with self.assertRaisesRegex(AttributeError, "immutable"):
            session.session_id = "replacement-id"

        self.assertEqual(registry.get("player-1").session_id, "stable-id")
        registry.release(session)
        self.assertIsNone(registry.get("player-1"))

    def test_world_requires_login(self):
        with self.assertRaises(SessionTransitionError):
            Session("s").enter_world()

    def test_duplicate_login_rejected(self):
        s = Session("s")
        s.authenticate("p")
        with self.assertRaises(SessionTransitionError):
            s.authenticate("another")
        self.assertEqual(s.player_id, "p")

    def test_close_is_terminal(self):
        s = Session("s")
        s.close()
        with self.assertRaises(SessionTransitionError):
            s.authenticate("p")
        with self.assertRaises(SessionTransitionError):
            s.enter_world()

    def test_invalid_ids_do_not_change_state(self):
        s = Session("s")
        for invalid in ("", "x" * 129, None, 3):
            with self.assertRaises(ValueError):
                s.authenticate(invalid)
        self.assertEqual(s.state, SessionState.CONNECTED)
        with self.assertRaises(ValueError):
            Session("")

    def test_string_subclasses_are_rejected_before_custom_length_hook(self):
        hostile = HostileString("attacker-controlled")
        with self.assertRaisesRegex(ValueError, "session_id"):
            Session(hostile)

        session = Session("valid-session")
        with self.assertRaisesRegex(ValueError, "player_id"):
            session.authenticate(hostile)
        self.assertEqual(session.state, SessionState.CONNECTED)
        self.assertIsNone(session.player_id)

    def test_invalid_initial_state_rejected(self):
        with self.assertRaises(ValueError):
            Session("s", SessionState.AUTHENTICATED)
        with self.assertRaises(TypeError):
            Session("s", "connected")

    def test_leave_world_requires_world(self):
        s = Session("s")
        with self.assertRaises(SessionTransitionError):
            s.leave_world()
        s.authenticate("p")
        with self.assertRaises(SessionTransitionError):
            s.leave_world()


    def test_player_id_cannot_be_reassigned_outside_authenticate(self):
        s = Session("s")
        s.authenticate("p")
        with self.assertRaisesRegex(AttributeError, "player_id"):
            s.player_id = "other"
        self.assertEqual(s.player_id, "p")
        self.assertEqual(s.state, SessionState.AUTHENTICATED)

    def test_state_cannot_skip_lifecycle_transitions(self):
        s = Session("s")
        with self.assertRaisesRegex(AttributeError, "state"):
            s.state = SessionState.IN_WORLD
        self.assertEqual(s.state, SessionState.CONNECTED)
        s.authenticate("p")
        s.enter_world()
        with self.assertRaisesRegex(AttributeError, "state"):
            s.state = SessionState.CLOSED
        self.assertEqual(s.state, SessionState.IN_WORLD)

    def test_close_clears_identity_and_is_terminal(self):
        s = Session("s")
        s.authenticate("p")
        s.close()
        self.assertIsNone(s.player_id)
        self.assertEqual(s.state, SessionState.CLOSED)
        with self.assertRaisesRegex(AttributeError, "player_id"):
            s.player_id = "replacement"


if __name__ == "__main__":
    unittest.main()
