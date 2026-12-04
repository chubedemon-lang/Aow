"""Graceful-shutdown regressions for the synthetic loopback TCP harness.

All bytes and framing in this module are synthetic test data.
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


class SyntheticTcpShutdownRegressionTests(unittest.TestCase):
    def test_close_terminates_idle_and_partial_frame_clients_and_listener(self):
        server = SyntheticTcpServer(
            reader_factory=_reader,
            handler=lambda frame: frame,
            io_timeout_seconds=1.0,
            frame_timeout_seconds=5.0,
            max_clients=3,
            max_read_chunk_bytes=16,
            max_write_bytes=64,
        )
        idle = partial = probe = None
        try:
            address = server.start()
            idle = socket.create_connection(address, timeout=2.0)
            idle.settimeout(2.0)
            partial = socket.create_connection(address, timeout=2.0)
            partial.settimeout(2.0)
            partial.sendall(b"\\x03x")

            self.assertTrue(
                _wait_until(lambda: server.active_connections == 2)
            )
            self.assertTrue(server.close(timeout_seconds=2.0))
            self.assertEqual(server.active_connections, 0)
            self.assertEqual(idle.recv(1), b"")
            self.assertEqual(partial.recv(1), b"")

            # Closing the listener must prevent a later connection from being
            # accepted. The OS may report either refusal or a reset.
            with self.assertRaises(OSError):
                probe = socket.create_connection(address, timeout=0.5)
        finally:
            for client in (probe, partial, idle):
                if client is not None:
                    client.close()
            self.assertTrue(server.close(timeout_seconds=2.0))


if __name__ == "__main__":
    unittest.main()
