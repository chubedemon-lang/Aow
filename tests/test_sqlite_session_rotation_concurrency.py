"""Concurrent durable-session rotation tests across independent SQLite connections."""

import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class ConcurrentSessionRotationTests(unittest.TestCase):
    def test_two_connections_rotating_same_token_have_one_winner(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sessions.sqlite3")
            now = 50_000.0
            initial_db = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                initial_store = SqliteSessionStore(
                    initial_db, ttl_seconds=120, clock=lambda: now
                )
                original = initial_store.issue(321)
            finally:
                initial_db.close()

            barrier = threading.Barrier(2)

            def rotate_once():
                connection = sqlite3.connect(
                    path, timeout=10, isolation_level=None
                )
                try:
                    store = SqliteSessionStore(
                        connection, ttl_seconds=120, clock=lambda: now
                    )
                    barrier.wait(timeout=5)
                    try:
                        return ("success", store.rotate(original))
                    except SessionError:
                        return ("rejected", None)
                finally:
                    connection.close()

            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(lambda _: rotate_once(), range(2)))

            winners = [
                token for status, token in outcomes if status == "success"
            ]
            rejected = [
                status for status, _ in outcomes if status == "rejected"
            ]
            self.assertEqual(len(winners), 1)
            self.assertEqual(len(rejected), 1)

            verify_db = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                verify = SqliteSessionStore(
                    verify_db, ttl_seconds=120, clock=lambda: now
                )
                with self.assertRaises(SessionError):
                    verify.resolve(original)
                self.assertEqual(verify.resolve(winners[0]), 321)
                self.assertEqual(
                    verify_db.execute(
                        "SELECT count(*) FROM durable_sessions"
                    ).fetchone()[0],
                    1,
                )
                self.assertFalse(verify_db.in_transaction)
            finally:
                verify_db.close()


if __name__ == "__main__":
    unittest.main()
