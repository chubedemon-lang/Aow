""""Regression tests for SyntheticTcpServer context-manager cleanup."""

import socket
import threading
import time
import unittest

from server.frame_reader import CallbackFrameReader
from server.synthetic_tcp_server import SyntheticTcpServer


def _reader():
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


def _wait_until(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class SyntheticTcpServerContextManagerTests(unittest.TestCase):
    def test_exception_inside_context_closes_listener_and_active_client(self):
        server = SyntheticTcpServer(
            _reader,
            lambda frame: frame,
            io_timeout_seconds=1.0,
            frame_timeout_seconds=1.0,
        )
        client = None
        try:
            with self.assertRaisesRegex(RuntimeError, "synthetic failure"):
                with server:
                    client = socket.create_connection(server.address, timeout=2.0)
                    client.settimeout(2.0)
                    self.assertTrue(
                        _wait_until(lambda: server.active_connections == 1)
                    )
                    raise RuntimeError("synthetic failure")

            self.assertTrue(server.closed)
            self.assertEqual(server.active_connections, 0)
            self.assertEqual(client.recv(1), b"")
            with self.assertRaises(RuntimeError):
                server.start()
        finally:
            if client is not None:
                client.close()
            server.close(timeout_seconds=2.0)

    def test_close_reports_blocked_handler_and_succeeds_after_release(self):
        entered = threading.Event()
        release = threading.Event()

        def handler(frame):
            entered.set()
            release.wait()
            return frame

        server = SyntheticTcpServer(
            _reader,
            handler,
            io_timeout_seconds=1.0,
            frame_timeout_seconds=1.0,
        )
        client = None
        try:
            server.start()
            client = socket.create_connection(server.address, timeout=2.0)
            client.settimeout(2.0)
            self.assertTrue(_wait_until(lambda: server.active_connections == 1))
            client.sendall(b"\\x01x")
            self.assertTrue(entered.wait(2.0))

            self.assertFalse(server.close(timeout_seconds=0.05))
            self.assertTrue(server.closed)

            release.set()
            self.assertTrue(
                _wait_until(lambda: server.active_connections == 0)
            )
            self.assertTrue(server.close(timeout_seconds=2.0))
        finally:
            release.set()
            if client is not None:
                client.close()
            server.close(timeout_seconds=2.0)

    def test_close_reports_blocked_reader_factory_and_releases_pending_client(self):
        factory_entered = threading.Event()
        factory_release = threading.Event()

        def blocked_factory():
            factory_entered.set()
            factory_release.wait()
            return _reader()

        server = SyntheticTcpServer(
            blocked_factory,
            lambda frame: frame,
            io_timeout_seconds=1.0,
            frame_timeout_seconds=1.0,
        )
        client = None
        try:
            server.start()
            client = socket.create_connection(server.address, timeout=2.0)
            client.settimeout(2.0)
            self.assertTrue(factory_entered.wait(2.0))

            # The accepted socket is pending setup, not yet an active channel.
            self.assertEqual(server.active_connections, 0)
            self.assertFalse(server.close(timeout_seconds=0.05))
            self.assertTrue(server.closed)
            self.assertEqual(client.recv(1), b"")

            factory_release.set()
            self.assertTrue(server.close(timeout_seconds=2.0))
            self.assertEqual(server.active_connections, 0)
        finally:
            factory_release.set()
            if client is not None:
                client.close()
            server.close(timeout_seconds=2.0)


if __name__ == "__main__":
    unittest.main()
