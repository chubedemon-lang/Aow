"""Regression tests for collision-safe synthetic session token issuance."""
import unittest
from unittest.mock import patch

from server.sessions import SessionError, SessionManager


class SessionTokenCollisionTests(unittest.TestCase):
    def test_collision_retries_without_replacing_existing_owner(self):
        sessions = SessionManager(ttl_seconds=30, clock=lambda: 100.0)
        original = sessions.issue(11)

        with patch(
            "server.sessions.secrets.token_urlsafe",
            side_effect=(original, "new-unique-token"),
        ):
            issued = sessions.issue(22)

        self.assertEqual(issued, "new-unique-token")
        self.assertEqual(sessions.resolve(original), 11)
        self.assertEqual(sessions.resolve(issued), 22)

    def test_repeated_collision_fails_closed_and_preserves_existing_session(self):
        sessions = SessionManager(ttl_seconds=30, clock=lambda: 100.0)
        original = sessions.issue(11)

        with patch(
            "server.sessions.secrets.token_urlsafe",
            return_value=original,
        ) as token_source:
            with self.assertRaisesRegex(
                SessionError, "could not allocate a unique session token"
            ):
                sessions.issue(22)

        self.assertEqual(token_source.call_count, sessions._TOKEN_ISSUE_ATTEMPTS)
        self.assertEqual(sessions.resolve(original), 11)
        self.assertEqual(len(sessions._sessions), 1)

    def test_invalid_token_source_output_fails_without_mutation(self):
        sessions = SessionManager(ttl_seconds=30, clock=lambda: 100.0)
        original = sessions.issue(11)

        for invalid in ("", None, b"not-text"):
            with self.subTest(invalid=invalid):
                with patch(
                    "server.sessions.secrets.token_urlsafe",
                    return_value=invalid,
                ):
                    with self.assertRaisesRegex(
                        SessionError, "session token source returned invalid token"
                    ):
                        sessions.issue(22)
                self.assertEqual(sessions.resolve(original), 11)
                self.assertEqual(len(sessions._sessions), 1)


if __name__ == "__main__":
    unittest.main()
