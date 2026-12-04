"""Regression for accept/reader-factory racing with server shutdown.

All sockets use IPv4 loopback and all bytes are synthetic.
"""

import socket
import threading
import time
import unittest

from server.frame_reader import CallbackFrameReader
from server.synthetic_tcp_server import SyntheticTcpServer


class SyntheticTcpAcceptCloseRaceTests(unittest.TestCase):
    def test_close_during_blocked_reader_factory_never_registers_worker(self):
        factory_entered = threading.Event()
        release_factory = threading.Event()
        created_readers = []

        def probe(prefix):
            if not prefix:
                return None
            return prefix[0] + 1

        def reader_factory():
            factory_entered.set()
            if not release_factory.wait(2.0):
                raise TimeoutError("test did not release reader factory")
            reader = CallbackFrameReader(
                probe,
                max_frame_bytes=64,
                max_buffer_bytes=64,
                max_probe_bytes=1,
            )
            created_readers.append(reader)
            return reader

        handled = []
        server = SyntheticTcpServer(
            reader_factory=reader_factory,
            handler=lambda frame: handled.append(frame),
            io_timeout_seconds=1.0,
            frame_timeout_seconds=1.0,
        )
        client = None
        try:
            address = server.start()
            client = socket.create_connection(address, timeout=2.0)
            client.settimeout(2.0)
            self.assertTrue(factory_entered.wait(1.0))

            # The accept thread is inside caller code. close() must report
            # incomplete shutdown rather than claiming success prematurely.
            self.assertFalse(server.close(timeout_seconds=0.05))
            self.assertEqual(server.active_connections, 0)

            release_factory.set()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if server.close(timeout_seconds=0.1):
                    break
                time.sleep(0.005)
            else:
                self.fail("accept thread did not finish after factory release")

            self.assertEqual(server.active_connections, 0)
            self.assertEqual(handled, [])
            self.assertEqual(client.recv(1), b"")
            self.assertEqual(len(created_readers), 1)
        finally:
            release_factory.set()
            if client is not None:
                client.close()
            self.assertTrue(server.close(timeout_seconds=2.0))


if __name__ == "__main__":
    unittest.main()
