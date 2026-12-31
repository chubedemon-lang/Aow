"""Cross-connection race regressions for durable synthetic map capacity."""
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor

from server.sqlite_map_capacity_store import (
    MapCapacityConfigurationError,
    MapCapacityExceeded,
    SqliteMapCapacityStore,
)
from server.sqlite_map_position_store import SqliteMapPositionStore


class SqliteMapCapacityConfigureRaceTests(unittest.TestCase):
    def test_configure_racing_first_reconcile_has_only_serializable_outcomes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "capacity-race.sqlite3")
            setup = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                positions = SqliteMapPositionStore(setup)
                capacity = SqliteMapCapacityStore(setup)
                positions.create("alpha")
                positions.create("bravo")
                positions.enter("alpha", "alpha-enter", 0, 11, 0, 0)
            finally:
                setup.close()

            barrier = threading.Barrier(2)

            def configure():
                connection = sqlite3.connect(
                    path, timeout=10, isolation_level=None
                )
                try:
                    store = SqliteMapCapacityStore(connection)
                    barrier.wait(timeout=5)
                    try:
                        store.configure_map(11, 1)
                        return "configured"
                    except MapCapacityConfigurationError:
                        return "configuration-rejected"
                finally:
                    connection.close()

            def enter_and_reconcile():
                connection = sqlite3.connect(
                    path, timeout=10, isolation_level=None
                )
                try:
                    positions = SqliteMapPositionStore(connection)
                    capacity = SqliteMapCapacityStore(connection)
                    barrier.wait(timeout=5)
                    connection.execute("BEGIN IMMEDIATE")
                    try:
                        positions.enter("bravo", "bravo-enter", 0, 11, 0, 0)
                        capacity.reconcile("bravo", 11)
                        connection.commit()
                        return "joined"
                    except MapCapacityExceeded:
                        connection.rollback()
                        return "capacity-rejected"
                    except BaseException:
                        connection.rollback()
                        raise
                finally:
                    connection.close()

            with ThreadPoolExecutor(max_workers=2) as pool:
                configured_future = pool.submit(configure)
                join_future = pool.submit(enter_and_reconcile)
                outcome = (configured_future.result(), join_future.result())

            verify = sqlite3.connect(path, timeout=10, isolation_level=None)
            try:
                positions = SqliteMapPositionStore(verify)
                capacity = SqliteMapCapacityStore(verify)
                configured_capacity = capacity.capacity(11)
                if outcome == ("configured", "capacity-rejected"):
                    self.assertEqual(configured_capacity, 1)
                    self.assertEqual(
                        capacity.members(11), frozenset({"alpha"})
                    )
                    self.assertEqual(positions.get("bravo").map_id, None)
                elif outcome == ("configuration-rejected", "joined"):
                    self.assertIsNone(configured_capacity)
                    self.assertFalse(capacity.members(11))
                    self.assertEqual(positions.get("alpha").map_id, 11)
                    self.assertEqual(positions.get("bravo").map_id, 11)
                else:
                    self.fail("race produced a non-serializable outcome: " + repr(outcome))
            finally:
                verify.close()


if __name__ == "__main__":
    unittest.main()
