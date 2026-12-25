"""Tests for trusted monotonic movement timing; no client clock is involved."""
import threading
import unittest

from server.monotonic_movement_clock import (
    MonotonicMovementClock,
    MovementClockCapacityError,
    MovementClockClosedError,
    MovementClockError,
)


class MonotonicMovementClockTests(unittest.TestCase):
    def test_first_sample_establishes_baseline_then_returns_elapsed(self):
        values = iter((100.0, 101.25, 103.0))
        clock = MonotonicMovementClock(clock=lambda: next(values))
        self.assertIsNone(clock.sample("character:101"))
        self.assertEqual(clock.sample("character:101"), 1.25)
        self.assertEqual(clock.sample("character:101"), 1.75)

    def test_entity_baselines_are_independent(self):
        values = iter((10.0, 20.0, 11.0, 22.0))
        clock = MonotonicMovementClock(clock=lambda: next(values))
        self.assertIsNone(clock.sample("a"))
        self.assertIsNone(clock.sample("b"))
        self.assertEqual(clock.sample("a"), 1.0)
        self.assertEqual(clock.sample("b"), 2.0)

    def test_backwards_clock_does_not_replace_previous_baseline(self):
        values = iter((5.0, 4.0, 6.5))
        clock = MonotonicMovementClock(clock=lambda: next(values))
        self.assertIsNone(clock.sample("a"))
        with self.assertRaises(MovementClockError):
            clock.sample("a")
        self.assertEqual(clock.sample("a"), 1.5)

    def test_invalid_clock_samples_do_not_replace_previous_baseline(self):
        for invalid in (True, float("nan"), float("inf"), "12"):
            with self.subTest(invalid=invalid):
                values = iter((10.0, invalid, 12.0))
                clock = MonotonicMovementClock(clock=lambda: next(values))
                self.assertIsNone(clock.sample("a"))
                with self.assertRaises(MovementClockError):
                    clock.sample("a")
                self.assertEqual(clock.sample("a"), 2.0)

    def test_forget_clears_baseline_and_is_idempotent(self):
        values = iter((1.0, 2.0, 9.0, 10.0))
        clock = MonotonicMovementClock(clock=lambda: next(values))
        self.assertIsNone(clock.sample("a"))
        self.assertEqual(clock.sample("a"), 1.0)
        self.assertTrue(clock.forget("a"))
        self.assertFalse(clock.forget("a"))
        self.assertIsNone(clock.sample("a"))

    def test_invalid_keys_are_rejected_without_reading_clock(self):
        def unexpected_clock():
            self.fail("clock must not be read for an invalid key")
        clock = MonotonicMovementClock(clock=unexpected_clock)
        for key in ("", 1, None, "x" * 257):
            with self.subTest(key=key), self.assertRaises(ValueError):
                clock.sample(key)
        with self.assertRaises(ValueError):
            clock.forget("")

    def test_capacity_rejects_new_entities_before_reading_clock(self):
        values = iter((1.0, 2.0, 3.0))
        clock = MonotonicMovementClock(clock=lambda: next(values), max_entities=2)
        self.assertIsNone(clock.sample("a"))
        self.assertIsNone(clock.sample("b"))
        with self.assertRaises(MovementClockCapacityError):
            clock.sample("c")
        # A rejected new entity must not consume the third clock sample.
        self.assertEqual(clock.sample("a"), 2.0)

    def test_forget_releases_capacity_for_another_entity(self):
        values = iter((1.0, 2.0, 3.0))
        clock = MonotonicMovementClock(clock=lambda: next(values), max_entities=1)
        self.assertIsNone(clock.sample("a"))
        self.assertTrue(clock.forget("a"))
        self.assertIsNone(clock.sample("b"))

    def test_capacity_configuration_is_strictly_bounded(self):
        for value in (True, 0, -1, 1.5, 1_000_001):
            with self.subTest(value=value), self.assertRaises(ValueError):
                MonotonicMovementClock(max_entities=value)

    def test_clear_releases_all_capacity_and_returns_removed_count(self):
        values = iter((1.0, 2.0, 3.0))
        clock = MonotonicMovementClock(clock=lambda: next(values), max_entities=2)
        self.assertIsNone(clock.sample("a"))
        self.assertIsNone(clock.sample("b"))
        self.assertEqual(clock.active_count, 2)

        self.assertEqual(clock.clear(), 2)
        self.assertEqual(clock.active_count, 0)
        self.assertEqual(clock.clear(), 0)

        # Clear is reusable before terminal shutdown.
        self.assertIsNone(clock.sample("c"))
        self.assertEqual(clock.active_count, 1)

    def test_clear_waits_for_inflight_sample_and_removes_its_baseline(self):
        entered_clock = threading.Event()
        release_clock = threading.Event()
        clear_started = threading.Event()
        results = []
        errors = []

        def blocking_clock():
            entered_clock.set()
            if not release_clock.wait(2.0):
                raise RuntimeError("test clock release timed out")
            return 1.0

        clock = MonotonicMovementClock(clock=blocking_clock)

        def sample():
            try:
                results.append(clock.sample("a"))
            except BaseException as exc:
                errors.append(exc)

        def clear():
            clear_started.set()
            try:
                results.append(clock.clear())
            except BaseException as exc:
                errors.append(exc)

        sampler = threading.Thread(target=sample)
        sampler.start()
        self.assertTrue(entered_clock.wait(1.0))

        clearer = threading.Thread(target=clear)
        clearer.start()
        self.assertTrue(clear_started.wait(1.0))
        release_clock.set()

        sampler.join(2.0)
        clearer.join(2.0)
        self.assertFalse(sampler.is_alive())
        self.assertFalse(clearer.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results, [None, 1])
        self.assertEqual(clock.active_count, 0)

    def test_close_is_terminal_clears_baselines_and_is_idempotent(self):
        values = iter((1.0, 2.0))
        clock = MonotonicMovementClock(clock=lambda: next(values), max_entities=2)
        self.assertIsNone(clock.sample("a"))
        self.assertIsNone(clock.sample("b"))

        self.assertFalse(clock.closed)
        self.assertEqual(clock.close(), 2)
        self.assertTrue(clock.closed)
        self.assertEqual(clock.active_count, 0)
        self.assertEqual(clock.close(), 0)

    def test_closed_clock_rejects_sample_before_reading_clock(self):
        reads = []

        def clock_source():
            reads.append(True)
            return 1.0

        clock = MonotonicMovementClock(clock=clock_source)
        self.assertIsNone(clock.sample("a"))
        self.assertEqual(len(reads), 1)
        self.assertEqual(clock.close(), 1)

        with self.assertRaises(MovementClockClosedError):
            clock.sample("a")
        with self.assertRaises(MovementClockClosedError):
            clock.sample("new")
        self.assertEqual(len(reads), 1)
        self.assertEqual(clock.active_count, 0)

    def test_close_waits_for_inflight_sample_and_prevents_resurrection(self):
        entered_clock = threading.Event()
        release_clock = threading.Event()
        results = []
        errors = []

        def blocking_clock():
            entered_clock.set()
            if not release_clock.wait(2.0):
                raise RuntimeError("test clock release timed out")
            return 1.0

        clock = MonotonicMovementClock(clock=blocking_clock)

        def sample():
            try:
                results.append(clock.sample("a"))
            except BaseException as exc:
                errors.append(exc)

        def close():
            try:
                results.append(clock.close())
            except BaseException as exc:
                errors.append(exc)

        sampler = threading.Thread(target=sample)
        sampler.start()
        self.assertTrue(entered_clock.wait(1.0))
        closer = threading.Thread(target=close)
        closer.start()
        release_clock.set()
        sampler.join(2.0)
        closer.join(2.0)

        self.assertFalse(sampler.is_alive())
        self.assertFalse(closer.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results, [None, 1])
        self.assertTrue(clock.closed)
        self.assertEqual(clock.active_count, 0)
        with self.assertRaises(MovementClockClosedError):
            clock.sample("a")

    def test_clear_and_forget_cannot_reopen_closed_clock(self):
        reads = []

        def clock_source():
            reads.append(True)
            return 1.0

        clock = MonotonicMovementClock(clock=clock_source)
        self.assertIsNone(clock.sample("a"))
        self.assertEqual(clock.close(), 1)
        self.assertEqual(clock.clear(), 0)
        self.assertFalse(clock.forget("a"))
        self.assertTrue(clock.closed)
        self.assertEqual(clock.active_count, 0)
        self.assertEqual(len(reads), 1)
        with self.assertRaises(MovementClockClosedError):
            clock.sample("a")
        self.assertEqual(len(reads), 1)

    def test_active_count_does_not_expose_or_mutate_entity_keys(self):
        clock = MonotonicMovementClock(clock=lambda: 1.0)
        self.assertEqual(clock.active_count, 0)
        clock.sample("private-entity-key")
        self.assertEqual(clock.active_count, 1)
        self.assertEqual(clock.active_count, 1)


if __name__ == "__main__":
    unittest.main()
