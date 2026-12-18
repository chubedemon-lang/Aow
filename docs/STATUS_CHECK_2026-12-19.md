# Repository verification — 2026-12-19

This note records a read-only repository/CI check. It is not an APK compatibility report.

## Checked revision

- Branch: `main`
- HEAD: `d20c6f1b157b44b85366cea02c44246c820f60f3`
- Checked at: 2026-12-19 (UTC)
- Open pull requests at check time: none.

## Main push workflows

All three workflows associated with the checked HEAD completed successfully:

| Workflow | Run | Result |
|---|---:|---|
| Protocol discovery tests | #1503 | success |
| Synthetic server tests | #1946 | success |
| AOW server quality | #1940 | success |

These are static-analysis, repository-quality, and synthetic tests. They are not an unchanged-APK end-to-end test.

## Scope confirmed in `docs/SERVER_STATUS.md`

Implemented components remain local/synthetic or generic infrastructure: SQLite-backed domain services, durable synthetic sessions, player/map/inventory/shop/combat/quest persistence, bounded stream buffering, callback-driven generic frame extraction, primitive payload codec, and a loopback-only synthetic TCP harness.

The generic frame reader deliberately accepts a caller-supplied probe. It does not define an AOW frame header, byte order, compression, message IDs, or message schema.

## APK evidence boundary

The repository documents static IL2CPP registration and primitive serializer evidence. That evidence does not establish active transport, endpoint selection, complete outer framing, Sender/Receiver symmetry, compression placement, handshake order, LoginRequest wire field order, or APK/server compatibility.

No provenance-reviewed authorized Client-to-Server byte fixture or local runtime trace was available in this check. The real AOW adapter therefore remains unimplemented/disabled.

## Safety boundary

No APK, extracted native assets, packet captures, credentials, player secrets, or proprietary resources were added. No publisher endpoint was contacted. No APK/client build was performed.

## Next acceptance evidence

1. A redacted, provenance-reviewed authorized client-to-server fixture.
2. Reproducible offline framing and serialization analysis against that fixture.
3. A local test-server trace from the unchanged APK.
4. Reproducible login, character initialization, map join, and movement tests before claiming compatibility.
