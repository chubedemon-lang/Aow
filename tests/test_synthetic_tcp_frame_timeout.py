"""Regression tests for partial-frame timeout isolation in the loopback harness.

Synthetic one-byte framing only; this does not describe the AOW wire format.
"""

import socket
import time
import unittest

from server.frame_reader import CallbackFrameReader
from server.synthetic_tcp_server import SyntheticTcpServer


def _probe(prefix):
    if not prefix:
        return None
    return prefix[0] + 1


def _reader():
    return CallbackFrameReader(
        _probe,
        max_frame_bytes=64,
        max_buffer_bytes=64,
        max_probe_bytes=1,
    )


def _wait_until(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class SyntheticTcpFrameTimeoutTests(unittest.TestCase):
    def test_partial_frame_timeout_closes_only_stalled_client(self):
        server = SyntheticTcpServer(
            reader_factory=_reader,
            handler=lambda frame: frame.upper(),
            io_timeout_seconds=1.0,
            frame_timeout_seconds=0.15,
            max_clients=2,
            max_read_chunk_bytes=16,
            max_write_bytes=64,
        )
        stalled = healthy = None
        try:
            address = server.start()
            stalled = socket.create_connection(address, timeout=2.0)
            stalled.settimeout(2.0)
            # The synthetic probe requires four bytes total; only two arrive.
            stalled.sendall(b"\x03a")
            self.assertTrue(
                _wait_until(lambda: server.active_connections == 0),
                "stalled partial frame should be closed at its frame deadline",
            )
            self.assertEqual(stalled.recv(1), b"")

            # A timed-out peer must not poison the listener or the next reader.
            healthy = socket.create_connection(address, timeout=2.0)
            healthy.settimeout(2.0)
            healthy.sendall(b"\x01b")
            self.assertEqual(healthy.recv(2), b"\x01B")
            self.assertEqual(server.active_connections, 1)
        finally:
            if healthy is not None:
                healthy.close()
            if stalled is not None:
                stalled.close()
            self.assertTrue(server.close())


if __name__ == "__main__":
    unittest.main()
