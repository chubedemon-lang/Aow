# Synthetic loopback TCP harness

This harness exercises the generic connected-socket channel with an actual
local TCP listener. It is **not** an AOW server listener, production service,
or APK-compatible transport. It deliberately does not define framing,
serialization, handshake, authentication, message IDs, or gameplay semantics.

## Safety boundary

- The listener binds only to a literal IPv4 loopback address.
- Port 0 asks the operating system for an ephemeral loopback port.
- Non-loopback clients are rejected after accept as a second boundary check.
- Active and pending connection setup are both counted against the client limit.
- Reader factories run on per-connection setup workers, never on the accept thread, so a blocked factory cannot stall later accepts.
- Each connection receives a fresh caller-created CallbackFrameReader; reusing
  one reader across clients is rejected to prevent buffered-byte crossover.
- The caller supplies the frame probe and handler; handler responses must be
  exact immutable bytes or None. The handler may run concurrently across clients.
- Payloads and peer addresses are not logged or persisted.
- The harness has no TLS or authentication and must never be exposed through a
  LAN address, reverse proxy, tunnel, or public VPS.

## Example

```python
from server.frame_reader import CallbackFrameReader
from server.synthetic_tcp_server import SyntheticTcpServer


def synthetic_probe(prefix):
    if not prefix:
        return None
    return prefix[0] + 1


def reader_factory():
    return CallbackFrameReader(
        synthetic_probe,
        max_frame_bytes=4096,
        max_buffer_bytes=4096,
        max_probe_bytes=1,
    )


def handler(frame):
    # Echo the complete caller-defined synthetic frame.
    return frame


with SyntheticTcpServer(reader_factory, handler) as server:
    print("loopback test address:", server.address)
```

The example's one-byte length convention is synthetic test data only. Do not
reuse it as an AOW frame contract. The handler receives exactly the bytes
returned by the supplied reader, including or excluding any header according
to that reader's own probe.

close() closes active channels and pending sockets, then joins the accept,
setup, and client workers for a bounded interval. It returns False if one
remains alive after the timeout, including when a caller-provided reader
factory or handler is blocked. A pending setup reserves one client slot before
the factory is invoked, preventing slow factories from bypassing the capacity
limit. Callbacks must be bounded for deterministic shutdown.

## Validation

```sh
python -m unittest discover -s tests -p 'test_synthetic_tcp_server.py' -v
```

These tests cover loopback-only binding, ephemeral ports, fragmented and
coalesced synthetic frames, clean peer half-close, active-client limits,
reader isolation, invalid handler responses, and bounded shutdown. Passing them validates only
this generic local harness. It does not enable the AOW transport adapter or
change the deployment status in docs/DEPLOYMENT.md.
