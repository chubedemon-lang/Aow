"""Account-wide revocation coverage for synthetic authorized map operations."""
import sqlite3
import unittest

from server.sessions import SessionError
from server.sqlite_authorized_map_position_service import (
    SqliteAuthorizedMapPositionService,
)
from server.synthetic_map_position import MapPosition, Position


class AccountWideRevocationMapTests(unittest.TestCase):
    def test_revoke_all_for_account_blocks_every_account_session_only(self):
        db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(db.close)
        db.execute(
            "CREATE TABLE characters ("
            "id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)"
        )
        db.executemany(
            "INSERT INTO characters(id, account_id) VALUES (?, ?)",
            ((101, 1), (202, 2)),
        )
        service = SqliteAuthorizedMapPositionService(
            db, ttl_seconds=30, clock=lambda: 2000.0
        )

        account_one_tokens = (
            service.sessions.issue(1),
            service.sessions.issue(1),
        )
        account_two_token = service.sessions.issue(2)

        service.create_position(account_one_tokens[0], 101)
        service.enter_map(
            account_one_tokens[0], 101, "account-one-enter", 0, 7, 10, 20
        )
        service.create_position(account_two_token, 202)
        service.enter_map(
            account_two_token, 202, "account-two-enter", 0, 8, 30, 40
        )

        self.assertEqual(service.sessions.revoke_all_for_account(1), 2)

        for token in account_one_tokens:
            with self.subTest(token=token), self.assertRaises(SessionError):
                service.get_position(token, 101)

        self.assertEqual(
            service.get_position(account_two_token, 202),
            MapPosition(8, Position(30, 40), 1),
        )
        self.assertEqual(
            service.positions.verify_integrity(),
            {"snapshots": 2, "mutations": 2},
        )


if __name__ == "__main__":
    unittest.main()
