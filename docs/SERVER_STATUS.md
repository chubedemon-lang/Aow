# AOW server-only delivery status

**Current scope:** Build an independently operated server compatible with the unchanged authorized AOW Android client. No Unity project, client rebuild, or new APK artifact is requested.

## Implemented — local/synthetic only

- Local-only Python mock HTTP API and SQLite domain for synthetic account/character creation and movement.
- Synthetic mock-domain usernames, character names and item identifiers accept exact built-in strings only; hostile string subclasses are rejected before custom methods can execute. This is input hardening for the local fixture, not an AOW identity or item-ID contract.
- The synthetic mock CLI now fails closed unless bound to a literal IPv4 loopback address. A separate SQLite online-backup utility creates read-only-source, integrity-checked snapshots and publishes them without overwriting an existing destination; this is local operational support only. A read-only preflight checks the existing mock SQLite integrity, foreign keys and required tables/columns; it explicitly reports that the prototype is neither APK-compatible nor production-ready. See docs/DEPLOYMENT.md.
- Synthetic SQLite inventory and player-state stores plus an atomic shop purchase store. Inventory creation now writes a revision-zero empty baseline receipt in the same transaction as the snapshot; the read-only inventory audit replays anchored histories from that baseline and explicitly reports legacy rows that predate the additive migration as unanchored. A purchase debits player currency, grants inventory, advances both revisions, writes both mutation-ledger rows and a durable idempotency receipt in one BEGIN IMMEDIATE transaction; tests cover concurrent duplicate requests and rollback. Offer IDs, items and prices remain synthetic. These methods are not exposed as authenticated HTTP routes.
- Process-local session lifecycle and a separate durable SQLite bearer-session store. The durable store hashes opaque tokens, enforces expiry/revocation, supports atomic bearer-token rotation with single-winner concurrent replay behavior, and survives process restarts. A separate local synthetic PBKDF2 account-auth service verifies enrolled credentials and issues a durable session after an in-transaction credential recheck; it can be composed with an optional persistent HMAC-keyed username failure limiter that clears atomically on success. The limiter is not a source-IP/network control; there is no HTTP route and this is not the APK login protocol.
- SqliteAuthorizedCharacterService resolves a durable session and creates, lists or reads one synthetic character per account; character creation and zero-balance wallet initialization commit together after validating unique ownership and foreign-key constraints. Its `get_with_initial_state()` read returns the owned character, player snapshot and map-position snapshot under one `BEGIN IMMEDIATE` transaction; missing player/map rows fail closed rather than being created or repaired. The default map, origin coordinates and wallet balance are synthetic placeholders, not AOW character-init rules.
- Shared SqliteCharacterAuthorizer resolves a durable session and checks characters.account_id ownership for a synthetic character ID.
- SqliteAuthorizedShopService holds BEGIN IMMEDIATE across in-transaction session resolution, characters.account_id ownership and the complete debit/grant/receipt transaction; the low-level shop store joins the caller-owned transaction. This serializes revocation with purchases and receipt replay. It remains a local domain service, not an authenticated HTTP route or AOW shop contract.
- SqliteAuthorizedInventoryService holds BEGIN IMMEDIATE across in-transaction session resolution, characters.account_id ownership and inventory create/read/apply; low-level store methods join the caller-owned transaction and do not commit it. This serializes revocation with protected inventory operations, including receipt replay. It remains a local domain service, not an authenticated HTTP route or AOW item contract.
- SqliteAuthorizedMapService holds BEGIN IMMEDIATE across session resolution, character ownership and map-position create/read/enter/move/leave; its low-level store joins the caller-owned transaction so revocation cannot race map state operations.
- SqliteAuthorizedPlayerStateService holds BEGIN IMMEDIATE across session resolution, character ownership and player snapshot create/read/apply; its low-level store joins the caller-owned transaction. Map and player-state services remain local Python domain services, not authenticated HTTP routes; ownership transfer is not supported.
- SqliteAuthorizedQuestAwardService holds BEGIN IMMEDIATE across session resolution, character ownership and synthetic reward-ledger grants/balance reads. Its isolated reward ledger remains available for existing tests but is not authoritative inventory and does not validate quest completion.
- SqliteAuthorizedQuestInventoryAwardService now grants one synthetic quest item into the existing inventory and writes a unique per-character/quest/item receipt in the same BEGIN IMMEDIATE transaction. Exact retries return the original inventory snapshot; a second request for the same quest/item is rejected. The trusted quest domain must validate completion before calling it. This is not an AOW quest contract and is not exposed as an HTTP route.
- Separate durable SQLite player snapshots with optimistic revisions and idempotent mutation receipts. SqlitePlayerStateStore.verify_integrity() now audits snapshot ranges, receipt ownership, contiguous revision history and receipt-to-snapshot consistency without writes; its baseline limitation is documented in docs/PLAYER_STATE_INTEGRITY.md. The store remains a domain persistence primitive and does not establish AOW player initialization or progression rules.
- Separate durable SQLite synthetic map-position snapshots with map-bound enter/move/leave transitions, optimistic revisions and idempotent receipts. The underlying store remains a persistence primitive and does not establish AOW map or movement rules.
- The synthetic map-position store records validated speed-limited moves as a distinct mutation operation, preventing an unvalidated `move` receipt from satisfying a `move_validated` retry (or vice versa); the read-only integrity audit replays both operation kinds. The speed configuration remains caller-supplied synthetic policy, not an AOW movement contract.
- `SqliteAuthorizedMapService.move_validated()` exposes that transition behind the same durable-session and character-ownership transaction as other map operations. Its elapsed interval must come from a trusted server-side monotonic clock; the local facade has no network route and does not define AOW movement physics.
- SQLite reward/quest ledgers and synthetic map/movement/combat/quest modules with local regression tests.
- A session-authorized SQLite combat facade persists deterministic synthetic battle snapshots and turn events with optimistic revisions and idempotent receipts; actor selection remains a trusted server-coordinator responsibility, and no HTTP/AOW route is exposed.
- Offline APK inventory, protocol-candidate and IL2CPP metadata/type/codegen analysis tools. They make no network requests and do not modify the APK.
- A bounded generic byte-stream buffer supports fragmented/coalesced chunks, exact reads, peeking, EOF and atomic capacity enforcement. It does not open sockets, parse frames or assume an AOW header.
- An isolated primitive payload codec mirrors the statically inspected SimpleSerializer/SimpleDeserializer operations: big-endian 16/32/64-bit values, UTF-16 code-unit strings, and one-byte boolean/byte values. Synthetic known-vector tests cover its behavior. It is not connected to network handlers and does not implement a packet frame or message schema.
- GitHub Actions for synthetic server tests, protocol discovery tests and repository quality checks.

## Verified APK evidence

- The authorized APK is Unity 6 / IL2CPP, metadata version 31, with Addressables.
- Static IL2CPP registration analysis maps 165/165 metadata images to native codegen modules and 197,631 metadata method definitions to 197,631 native method-pointer slots.
- Private read-only native method-body inspection provides static evidence for primitive serializer byte order and string/boolean behavior, as documented in docs/AOW_PRIMITIVE_SERIALIZATION.md.
- This remains primitive payload evidence only. It does not establish active transport, outer framing, message IDs on the wire, LoginRequest field order, endpoint choice, handshake sequence or APK/server compatibility.

## Not implemented or not verified

- Production authentication, account registration/login routes, source/network abuse controls, transport security and secure session integration. The current PBKDF2 and optional per-username limiter are synthetic local primitives only.
- Verified transport, outer framing, complete message serializer/deserializer contract, handshake, version negotiation or endpoint selection for the unchanged APK.
- APK connectivity or an end-to-end login → player initialization → map join → movement flow.
- Authoritative AOW item catalog, economy, combat/skills, quest rules, matchmaking or production anti-cheat.
- A production deployment bundle. The current mock API binds only to localhost and is deliberately not suitable for public exposure.

## Acceptance criteria

1. Verify transport and message flow through authorized, redacted evidence from the unchanged APK and local tests.
2. Implement and test an actual protocol adapter only after the real wire contract is known.
3. Integrate authenticated account ownership, durable sessions and player persistence behind that verified adapter.
4. Demonstrate client login → player initialization → map join → movement → inventory → combat with reproducible logs and fixtures.
5. Deliver server source and reproducible deployment instructions with smoke tests.

No APK output should be expected from this server-only repository. CI reports tests, not an Android build.

## Privacy and security

This GitHub repository is public. Never commit the original APK, proprietary extracted assets, player secrets, private network captures or credentials. Do not probe publisher infrastructure without authorization.


## Durable session integrity audit — 2026-11-20

- The synthetic SQLite session store now reports total, active, and expired row counts from one consistent read snapshot.
- Integrity validation passes the captured clock value into the shared row validator, so future-dated sessions are rejected just as they are during token resolution.
- The audit remains read-only: it does not purge expired rows, repair state, or emit token digests. Added regression coverage for counts, future timestamps, and preservation of corrupt rows on failure.
- This is local persistence hardening only. It does not establish AOW authentication, handshake, login messages, or APK compatibility. See [SESSION_STORE_INTEGRITY.md](SESSION_STORE_INTEGRITY.md).


## Synthetic loopback TCP harness — 2026-12-03

- Added a bounded IPv4-loopback-only TCP harness around the existing generic SocketFrameChannel. It requires a fresh caller-created CallbackFrameReader per client (reader reuse is rejected), uses a caller-supplied handler, supports an ephemeral loopback port, caps active clients, and provides bounded shutdown.
- The harness defines no AOW frame format, serializer, authentication, handshake, message IDs or gameplay semantics. Its tests use only synthetic bytes and local socket connections.
- This does not enable the AOW transport adapter or change the localhost-only deployment restriction. See [SYNTHETIC_TCP_TEST_SERVER.md](SYNTHETIC_TCP_TEST_SERVER.md).
