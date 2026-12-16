# Protocol evidence acceptance gate

This checklist is a fail-closed gate for any future adapter intended to speak to the unchanged AOW APK. It does not define an AOW packet format and does not promote static-analysis candidates into runtime facts.

## Evidence classes

Record every claim with exactly one primary class:

- **Static** — APK/native call-path or metadata evidence. Useful for candidate discovery; never sufficient by itself to assert active wire behavior.
- **Runtime** — observation from an authorized, isolated local test-client session, with the client build/fingerprint and capture method recorded privately.
- **Synthetic** — bytes or behavior created by tests. Validates our implementation only; it is not evidence about AOW.
- **Inferred** — a hypothesis derived from other evidence. Must name its supporting observations and remain explicitly unverified.

Do not merge these classes in summaries. In particular, a synthetic known-vector test cannot upgrade a static candidate to runtime-verified.

## Required private provenance record

Before a capture or trace is used, retain a private provenance record containing:

1. Authorization and scope for the APK and local test environment.
2. APK fingerprint/build identity and the analysis tool versions.
3. Capture origin (client-to-server or server-to-client), local test topology, and whether TLS/compression or other transforms were active or unknown.
4. Capture start/end conditions, stream segmentation information, and any dropped/truncated-byte indicators.
5. A cryptographic digest of the original private artifact and a chain-of-custody note.
6. Redaction steps and a statement that credentials, tokens, account identifiers, personal data, endpoints and unrelated traffic were excluded.

Do not publish the original APK, native assets, raw private captures, credentials, player data, or sensitive endpoints in this public repository. Publish only reviewed, non-sensitive derived facts or synthetic fixtures when redistribution is authorized.

## Per-claim acceptance record

For each proposed field, frame boundary, message type, handshake transition, or login field, record:

- Claim identifier and exact scope.
- Evidence class and private provenance reference.
- Direction and observation count.
- Byte offsets/ranges and coverage; explicitly identify gaps and truncation.
- Whether bytes are observed directly or decoded/inferred.
- Competing interpretations and unresolved ambiguity.
- Independent reproduction result using a second authorized capture or controlled test.
- Tests covering fragmentation, coalescing, partial headers/bodies, EOF, invalid lengths, over-limit lengths, and malformed encodings where applicable.

Never assign semantics to an integer, hash key, sequence, or message identifier solely from its position or use as a lookup key.

## Transport/framing gate

A complete framing claim requires all of the following:

1. Reassemble the same byte stream across arbitrary TCP chunk boundaries.
2. Demonstrate exact header/body boundaries with complete byte coverage in both directions.
3. Establish signedness, byte order, marker handling, length origin (header-inclusive or body-only), and maximum accepted size from evidence.
4. Establish sender/receiver symmetry or document a proven asymmetry.
5. Determine compression/encryption placement and activation state, or explicitly keep the adapter disabled.
6. Reproduce the decoder against at least two independently collected authorized local traces, including a fragmented/coalesced case. Each trace must have its own private artifact SHA-256 recorded in the evidence record; two notes pointing to the same trace do not count twice.
7. Reject truncation, negative/overflowing lengths, excessive allocations, malformed payloads and trailing-byte ambiguity without desynchronizing subsequent frames.

A receive-side static candidate alone does not pass this gate. The existing bounded helper and generic stream buffer must remain isolated until every applicable item is met.

## Handshake/login gate

Do not implement or enable an AOW handshake/login route until the following are observed and independently reproduced:

- Client/server message ordering and direction.
- Version/build negotiation and rejection behavior, if present.
- Every serialized field's order, width, encoding, optionality and null/empty distinction.
- Authentication/session semantics without publishing secrets.
- Failure responses and state transitions.
- Character selection/initialization response contract.

A method name, serializer callsite count, metadata mapping, or guessed field order is not a wire contract.

## Adapter enablement decision

The adapter stays **disabled** if any required item is missing, ambiguous, inferred-only, or based solely on synthetic fixtures. An approval record must link each enabled behavior to accepted evidence and tests. No official/publisher infrastructure may be contacted to fill evidence gaps.

## Current repository boundary

The current repository documents primitive payload behavior from static inspection, a candidate receive branch, generic bounded stream utilities, and a loopback-only synthetic TCP harness. These are separate layers. None establishes complete AOW framing, handshake, login, or unchanged-APK compatibility.

Revisit this gate when an authorized, provenance-reviewed local client trace becomes available. Until then, continue only independent synthetic server modules and keep real-APK adapter code disconnected.
