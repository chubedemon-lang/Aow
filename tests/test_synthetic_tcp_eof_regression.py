"""Integration regressions for EOF and incomplete-frame timeout isolation.

All framing here is synthetic test data; no AOW wire format is assumed.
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


class SyntheticTcpEofRegressionTests(unittest.TestCase):
    def _server(self, handler, **overrides):
        options = {
            "reader_factory": _reader,
            "handler": handler,
            "io_timeout_seconds": 1.0,
            "frame_timeout_seconds": 0.25,
            "max_clients": 2,
            "max_read_chunk_bytes": 16,
            "max_write_bytes": 64,
        }
        options.update(overrides)
        return SyntheticTcpServer(**options)

    def test_truncated_frame_at_peer_eof_closes_only_that_connection(self):
        handled = []
        server = self._server(lambda frame: handled.append(frame) or frame)
        truncated = healthy = None
        try:
            address = server.start()
            truncated = socket.create_connection(address, timeout=2.0)
            truncated.settimeout(2.0)
            # Synthetic prefix declares four total bytes; only two arrive.
            truncated.sendall(b"\x03x")
            truncated.shutdown(socket.SHUT_WR)
            self.assertEqual(truncated.recv(1), b"")
            self.assertTrue(_wait_until(lambda: server.active_connections == 0))
            self.assertEqual(handled, [])

            healthy = socket.create_connection(address, timeout=2.0)
            healthy.settimeout(2.0)
            healthy.sendall(b"\x01y")
            self.assertEqual(healthy.recv(2), b"\x01y")
            self.assertEqual(handled, [b"\x01y"])
            self.assertEqual(server.active_connections, 1)
        finally:
            if healthy is not None:
                healthy.close()
            if truncated is not None:
                truncated.close()
            self.assertTrue(server.close())

    def test_incomplete_frame_deadline_closes_only_that_connection(self):
        handled = []
        server = self._server(lambda frame: handled.append(frame) or frame)
        stalled = healthy = None
        try:
            address = server.start()
            stalled = socket.create_connection(address, timeout=2.0)
            stalled.settimeout(2.0)
            stalled.sendall(b"\x03x")
            self.assertTrue(
                _wait_until(lambda: server.active_connections == 0, timeout=2.0)
            )
            self.assertEqual(handled, [])
            self.assertEqual(stalled.recv(1), b"")

            healthy = socket.create_connection(address, timeout=2.0)
            healthy.settimeout(2.0)
            healthy.sendall(b"\x01z")
            self.assertEqual(healthy.recv(2), b"\x01z")
            self.assertEqual(handled, [b"\x01z"])
            self.assertEqual(server.active_connections, 1)
        finally:
            if healthy is not None:
                healthy.close()
            if stalled is not None:
                stalled.close()
            self.assertTrue(server.close())


if __name__ == "__main__":
    unittest.main()
