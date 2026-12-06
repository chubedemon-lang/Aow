"""Regression coverage for sequential TCP reader reuse.

All framing here is synthetic and one-byte length-prefixed; it is not AOW.
"""

import socket
import time
import unittest

from server.frame_reader import CallbackFrameReader
from server.synthetic_tcp_server import SyntheticTcpServer


def make_reader():
    def probe(prefix):
        if not prefix:
            return None
        return prefix[0] + 1

    return CallbackFrameReader(
        probe,
        max_frame_bytes=64,
        max_buffer_bytes=64,
        max_probe_bytes=1,
    )


def recv_exact(sock, count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk:
            raise AssertionError("peer closed before expected bytes arrived")
        result.extend(chunk)
    return bytes(result)


def wait_until(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class SyntheticTcpReaderReuseRegressionTests(unittest.TestCase):
    def test_reader_factory_cannot_reuse_reader_after_prior_client_closes(self):
        shared_reader = make_reader()
        server = SyntheticTcpServer(
            lambda: shared_reader,
            lambda frame: frame,
            io_timeout_seconds=1.0,
            frame_timeout_seconds=1.0,
            max_clients=1,
            max_read_chunk_bytes=16,
            max_write_bytes=64,
        )
        first = second = None
        try:
            address = server.start()
            first = socket.create_connection(address, timeout=2.0)
            first.settimeout(2.0)
            first.sendall(bytes((1,)) + b"a")
            self.assertEqual(recv_exact(first, 2), bytes((1,)) + b"a")
            first.close()
            first = None
            self.assertTrue(wait_until(lambda: server.active_connections == 0))

            second = socket.create_connection(address, timeout=2.0)
            second.settimeout(2.0)
            self.assertEqual(second.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 0))
        finally:
            if second is not None:
                second.close()
            if first is not None:
                first.close()
            self.assertTrue(server.close())


if __name__ == "__main__":
    unittest.main()
