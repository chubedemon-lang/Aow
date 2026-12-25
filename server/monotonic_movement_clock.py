"""Per-entity trusted monotonic timing for synthetic server movement checks.

This utility is transport-independent and is not an AOW movement contract.
Never feed it timestamps or durations supplied by a client.
"""
import math
import threading
import time


class MovementClockError(ValueError):
    """Raised when a trusted monotonic clock sample is invalid."""


class MovementClockCapacityError(MovementClockError):
    """Raised when a new entity would exceed the configured baseline limit."""


class MovementClockClosedError(MovementClockError):
    """Raised when sampling is attempted after terminal shutdown."""


class MonotonicMovementClock:
    """Measure elapsed server time between samples for independent entities.

    The first sample for a key establishes a baseline and returns None. Later
    samples return a strictly positive elapsed duration. A backwards or invalid
    clock sample does not replace the previous baseline. The number of retained
    entity baselines is bounded; callers must forget keys at lifecycle teardown.
    """

    def __init__(self, clock=None, *, max_entities=100_000):
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable")
        if type(max_entities) is not int or not 1 <= max_entities <= 1_000_000:
            raise ValueError("max_entities must be an integer from 1 to 1000000")
        self._clock = time.monotonic if clock is None else clock
        self._max_entities = max_entities
        self._last = {}
        self._closed = False
        self._lock = threading.Lock()

    @staticmethod
    def _key(key):
        if type(key) is not str or not key or len(key) > 256:
            raise ValueError("movement clock key must be a non-empty string of at most 256 characters")
        return key

    @property
    def active_count(self):
        """Return the number of retained entity baselines without exposing keys."""
        with self._lock:
            return len(self._last)

    @property
    def closed(self):
        """Return whether terminal shutdown has begun."""
        with self._lock:
            return self._closed

    def sample(self, key):
        """Return elapsed server seconds, or None when establishing a baseline."""
        key = self._key(key)
        with self._lock:
            if self._closed:
                raise MovementClockClosedError("movement clock is closed")
            previous = self._last.get(key)
            if previous is None and len(self._last) >= self._max_entities:
                raise MovementClockCapacityError("movement clock entity capacity reached")

            raw = self._clock()
            if type(raw) not in (int, float):
                raise MovementClockError("monotonic clock must return a built-in number")
            try:
                now = float(raw)
            except (OverflowError, ValueError):
                raise MovementClockError("monotonic clock sample is outside the supported range") from None
            if not math.isfinite(now):
                raise MovementClockError("monotonic clock sample must be finite")

            if previous is None:
                self._last[key] = now
                return None

            elapsed = now - previous
            if not math.isfinite(elapsed) or elapsed <= 0:
                raise MovementClockError("monotonic clock did not advance")
            self._last[key] = now
            return elapsed

    def forget(self, key):
        """Forget one entity baseline, for example after session teardown."""
        key = self._key(key)
        with self._lock:
            return self._last.pop(key, None) is not None

    def clear(self):
        """Drop every retained baseline during controlled server shutdown.

        Returns the number of entries removed. Sampling can begin again after
        this operation; callers must establish fresh baselines before applying
        elapsed-time movement validation.
        """
        with self._lock:
            removed = len(self._last)
            self._last.clear()
            return removed

    def close(self):
        """Permanently stop sampling and release all retained baselines.

        Unlike clear(), close() is terminal: later samples fail before the
        injected clock is called. The lock serializes shutdown with in-flight
        samples, so no baseline can be added after close() returns.
        """
        with self._lock:
            self._closed = True
            removed = len(self._last)
            self._last.clear()
            return removed
