# Monotonic movement clock

`MonotonicMovementClock` is a transport-independent helper for measuring elapsed server time between movement validations. It is a synthetic server utility, not an AOW protocol or movement-rules implementation.

## Contract

- The clock source defaults to Python's `time.monotonic`; tests may inject a deterministic callable.
- The first sample for an entity key records a baseline and returns `None`. Do not accept a speed-limited movement until a valid elapsed interval is available.
- Subsequent samples return a strictly positive elapsed duration.
- Invalid, non-finite, or backwards samples raise `MovementClockError` and preserve the previous baseline.
- Keys are local server identifiers, not client-controlled timestamps or packet fields.
- Call `forget(key)` when the entity/session lifecycle ends to release its baseline.

## Integration boundary

Pass only the returned elapsed duration to the existing synthetic movement validator. Never use a wall-clock timestamp, a client timestamp, or a client-reported duration. The helper's in-memory baselines are process-local and intentionally are not persisted across restart; establish a fresh baseline after restart or session recovery.

No AOW coordinate units, movement speed, tick rate, packet layout, handshake, or compatibility claim is defined here.
