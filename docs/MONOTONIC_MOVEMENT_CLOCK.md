# Monotonic movement clock

`MonotonicMovementClock` is a transport-independent helper for measuring elapsed server time between movement validations. It is a synthetic server utility, not an AOW protocol or movement-rules implementation.

## Contract

- The clock source defaults to Python's `time.monotonic`; tests may inject a deterministic callable.
- The first sample for an entity key records a baseline and returns `None`. Do not accept a speed-limited movement until a valid elapsed interval is available.
- Subsequent samples return a strictly positive elapsed duration.
- Invalid, non-finite, or backwards samples raise `MovementClockError` and preserve the previous baseline.
- Retained baselines are bounded by `max_entities` (default 100,000; accepted range 1–1,000,000). A new entity is rejected with `MovementClockCapacityError` when full; existing entities can still sample.
- `active_count` reports the number of retained baselines without exposing entity keys.
- Call `forget(key)` when one entity/session lifecycle ends to release its baseline and capacity.
- Call `clear()` when the instance will be reused; it releases every baseline and returns the number removed. It is safe to call repeatedly.\n- Call `close()` for terminal shutdown. It marks the clock closed, releases every baseline, and returns the number removed. Repeated calls return zero; later `sample()` calls raise `MovementClockClosedError` before reading the clock.

## Integration boundary

Pass only the returned elapsed duration to the existing synthetic movement validator. Never use a wall-clock timestamp, a client timestamp, or a client-reported duration. The helper's in-memory baselines are process-local and intentionally are not persisted across restart; establish a fresh baseline after restart or session recovery. After `clear()`, every entity must establish a fresh baseline before elapsed-time validation resumes. After `close()`, sampling cannot resume; construct a new clock for a new server lifecycle.

The capacity limit bounds memory growth but does not replace authentication, per-account rate limits, or lifecycle cleanup. No AOW coordinate units, movement speed, tick rate, packet layout, handshake, or compatibility claim is defined here.
