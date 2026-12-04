"""Linearizability tests for durable session rotation versus revocation.

Synthetic SQLite concurrency only; this is not APK authentication coverage.
"""
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from server.sessions import SessionError
from server.sqlite_session_store import SqliteSessionStore


class SessionRotationRevocationRaceTests(unittest.TestCase):
    def test_rotate_and_revoke_same_token_have_one_serializable_outcome(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sessions.sqlite3")
            now = 50_000.0
            setup = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                initial_store = SqliteSessionStore(
                    setup, ttl_seconds=120, clock=lambda: now
                )
                original = initial_store.issue(90210)
            finally:
                setup.close()

            barrier = Barrier(2)

            def rotate():
                connection = sqlite3.connect(
                    path, timeout=10, isolation_level=None
                )
                try:
                    store = SqliteSessionStore(
                        connection, ttl_seconds=120, clock=lambda: now
                    )
                    barrier.wait(timeout=5)
                    try:
                        return ("rotated", store.rotate(original))
                    except SessionError:
                        return ("rejected", None)
                finally:
                    connection.close()

            def revoke():
                connection = sqlite3.connect(
                    path, timeout=10, isolation_level=None
                )
                try:
                    store = SqliteSessionStore(
                        connection, ttl_seconds=120, clock=lambda: now
                    )
                    barrier.wait(timeout=5)
                    return ("revoked", store.revoke(original))
                finally:
                    connection.close()

            with ThreadPoolExecutor(max_workers=2) as pool:
                rotate_future = pool.submit(rotate)
                revoke_future = pool.submit(revoke)
                rotate_result = rotate_future.result(timeout=15)
                revoke_result = revoke_future.result(timeout=15)

            verify_db = sqlite3.connect(
                path, timeout=10, isolation_level=None
            )
            try:
                verify = SqliteSessionStore(
                    verify_db, ttl_seconds=120, clock=lambda: now
                )
                rows = verify_db.execute(
                    "SELECT account_id, expires_at FROM durable_sessions"
                ).fetchall()

                if rotate_result[0] == "rotated":
                    # Rotation linearized first: the old digest was removed,
                    # so revoking it afterwards is an idempotent no-op.
                    self.assertEqual(revoke_result, ("revoked", False))
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(verify.resolve(rotate_result[1]), 90210)
                    with self.assertRaisesRegex(SessionError, "invalid session"):
                        verify.resolve(original)
                else:
                    # Revocation linearized first: rotation cannot resurrect
                    # the revoked bearer token or create a replacement.
                    self.assertEqual(rotate_result, ("rejected", None))
                    self.assertEqual(revoke_result, ("revoked", True))
                    self.assertEqual(rows, [])
                    with self.assertRaisesRegex(SessionError, "invalid session"):
                        verify.resolve(original)
            finally:
                verify_db.close()


if __name__ == "__main__":
    unittest.main()
