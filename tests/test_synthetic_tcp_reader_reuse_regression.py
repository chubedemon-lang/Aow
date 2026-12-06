"""Regression coverage for sequential TCP reader reuse.

All framing here is synthetic and one-byte length-prefixed; it is not AOW.
"""

import socket
import time
import unittest

from tests.test_synthetic_tcp_server import make_reader, recv_exact, wait_until
from server.synthetic_tcp_server import SyntheticTcpServer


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
