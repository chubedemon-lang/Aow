"""Regression tests for read-only SQLite session-store initialization."""
import sqlite3
import unittest

from server.sqlite_session_store import SqliteSessionStore


class ReadOnlyIncompleteSchemaTests(unittest.TestCase):
    def test_query_only_connection_rejects_missing_expiry_index_without_writing(self):
        connection = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(connection.close)
        connection.execute(
            """CREATE TABLE durable_sessions (
                token_hash BLOB PRIMARY KEY
                    CHECK(typeof(token_hash) = 'blob' AND length(token_hash) = 32),
                account_id INTEGER NOT NULL CHECK(account_id > 0),
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL CHECK(expires_at > created_at)
            )"""
        )
        connection.execute("PRAGMA query_only = ON")

        with self.assertRaisesRegex(
            ValueError, "read-only connection cannot initialize incomplete session store"
        ):
            SqliteSessionStore(connection, clock=lambda: 1000.0)

        self.assertFalse(connection.in_transaction)
        self.assertIsNone(connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type='index' AND name='durable_sessions_expiry'"
        ).fetchone())


if __name__ == "__main__":
    unittest.main()
