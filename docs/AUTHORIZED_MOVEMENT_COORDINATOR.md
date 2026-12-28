# Authorized synthetic movement coordinator

`AuthorizedMovementCoordinator` composes the existing durable-session map-position
service with `MonotonicMovementClock`. It accepts no client timestamp or
client-supplied elapsed interval.

## Lifecycle

1. After a successful synthetic map entry, call `prime(token, character_id)`.
   This re-checks session ownership and establishes a fresh server-clock baseline.
2. Call `move(..., max_speed=...)`. The coordinator checks ownership before
   sampling time, then calls the durable authorized move service, which checks
   ownership again inside its write transaction.
3. A rejected move consumes its elapsed-time sample. A caller cannot accumulate
   extra movement allowance by repeatedly submitting rejected coordinates.
4. After a successful leave, the baseline is discarded. On disconnect or
   terminal session teardown, call `forget(token, character_id)` with the
   disconnecting session's token. The clock key uses a SHA-256 digest of that
   token plus the character ID; raw bearer tokens are not retained. This keeps
   stale connection cleanup from deleting a replacement session's baseline.

A move without a baseline raises `MovementBaselineRequired` and does not mutate
map position. The timing map is process-local; after process restart, each
character must be primed again. The host must invoke `forget` for disconnected
entities to release bounded clock capacity.

## Evidence boundary

This is a synthetic server-domain composition and test harness only. The
coordinate units and speed limit are caller-defined. It does not establish AOW
movement units, map identifiers, packet fields, framing, handshake, login, or
compatibility with the unchanged APK. No network route is registered. Do not
pass client timestamps or elapsed intervals into the underlying service.

## Terminal shutdown

After the host stops accepting and dispatching movement operations, call
`close()` on the coordinator during terminal server shutdown. It delegates
to the monotonic clock's terminal close operation, releases all retained
session baselines, and prevents later samples from silently establishing new
state. It returns the number of baselines removed. The operation is
idempotent. Ordinary disconnect must still use `forget(token, character_id)`
so one session cannot clear another session's baseline.
