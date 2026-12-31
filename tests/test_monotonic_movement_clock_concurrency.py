"""Concurrent capacity admission tests for the synthetic movement clock.

These tests exercise local server lifecycle bookkeeping only; they do not
describe an AOW client movement packet or wire contract.
"""
import threading
import unittest

from server.monotonic_movement_clock import (
    MonotonicMovementClock,
    MovementClockCapacityError,
)


class MonotonicMovementClockConcurrencyTests(unittest.TestCase):
    def test_concurrent_first_samples_cannot_exceed_entity_capacity(self):
        barrier = threading.Barrier(3)
        results = []
        rejected = []
        errors = []
        result_lock = threading.Lock()

        clock = MonotonicMovementClock(clock=lambda: 100.0, max_entities=1)

        def sample(key):
            try:
                barrier.wait(timeout=2.0)
                value = clock.sample(key)
                with result_lock:
                    results.append((key, value))
            except MovementClockCapacityError as exc:
                with result_lock:
                    rejected.append((key, exc))
            except BaseException as exc:
                with result_lock:
                    errors.append(exc)

        threads = [
            threading.Thread(target=sample, args=("character:a",)),
            threading.Thread(target=sample, args=("character:b",)),
        ]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=2.0)
        for thread in threads:
            thread.join(timeout=2.0)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 1)
        self.assertEqual(len(rejected), 1)
        self.assertIsNone(results[0][1])
        self.assertNotEqual(results[0][0], rejected[0][0])
        self.assertIsInstance(rejected[0][1], MovementClockCapacityError)
        self.assertEqual(clock.active_count, 1)

        rejected_key = rejected[0][0]
        with self.assertRaises(MovementClockCapacityError):
            clock.sample(rejected_key)
        self.assertEqual(clock.active_count, 1)

    def test_concurrent_samples_for_same_key_serialize_baseline_and_elapsed(self):
        barrier = threading.Barrier(3)
        values = iter((10.0, 11.0))
        clock = MonotonicMovementClock(clock=lambda: next(values), max_entities=1)
        results = []
        errors = []
        result_lock = threading.Lock()

        def sample():
            try:
                barrier.wait(timeout=2.0)
                value = clock.sample("character:shared")
                with result_lock:
                    results.append(value)
            except BaseException as exc:
                with result_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=sample) for _ in range(2)]
        for thread in threads:
            thread.start()
        barrier.wait(timeout=2.0)
        for thread in threads:
            thread.join(timeout=2.0)

        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertCountEqual(results, [None, 1.0])
        self.assertEqual(clock.active_count, 1)


if __name__ == "__main__":
    unittest.main()
