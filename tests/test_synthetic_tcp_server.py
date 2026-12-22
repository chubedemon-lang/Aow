"""Tests for the loopback-only synthetic TCP integration harness."""

import socket
import threading
import time
import unittest

from server.frame_reader import CallbackFrameReader
from server.runtime_safety import RuntimeSafetyError
from server.synthetic_tcp_server import SyntheticTcpServer


def synthetic_probe(prefix):
    """Test-only framing: one byte gives the number of following bytes."""
    if not prefix:
        return None
    return prefix[0] + 1


def make_reader():
    return CallbackFrameReader(
        synthetic_probe,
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


class SyntheticTcpServerTests(unittest.TestCase):
    def make_server(self, handler, **kwargs):
        options = {
            "reader_factory": make_reader,
            "handler": handler,
            "io_timeout_seconds": 1.0,
            "frame_timeout_seconds": 1.0,
            "max_read_chunk_bytes": 16,
            "max_write_bytes": 64,
        }
        options.update(kwargs)
        return SyntheticTcpServer(**options)

    def test_only_literal_ipv4_loopback_and_valid_limits_are_accepted(self):
        for host in ("0.0.0.0", "192.168.1.10", "localhost", "::1", ""):
            with self.subTest(host=host), self.assertRaises(RuntimeSafetyError):
                self.make_server(lambda frame: frame, host=host)

        for port in (True, -1, 65536, "0"):
            with self.subTest(port=port), self.assertRaises(RuntimeSafetyError):
                self.make_server(lambda frame: frame, port=port)

        with self.assertRaises(ValueError):
            self.make_server(lambda frame: frame, io_timeout_seconds=1)
        with self.assertRaises(ValueError):
            self.make_server(lambda frame: frame, max_clients=True)

    def test_ephemeral_port_binds_loopback_and_close_is_idempotent(self):
        server = self.make_server(lambda frame: None)
        address = server.start()
        self.assertEqual(address[0], "127.0.0.1")
        self.assertGreater(address[1], 0)
        self.assertEqual(server.address, address)
        self.assertTrue(server.close())
        self.assertTrue(server.closed)
        self.assertTrue(server.close())
        with self.assertRaises(RuntimeError):
            server.start()

    def test_fragmented_and_coalesced_frames_round_trip(self):
        prefix_seen = threading.Event()

        def observed_probe(prefix):
            if not prefix:
                return None
            prefix_seen.set()
            return prefix[0] + 1

        def observed_reader_factory():
            return CallbackFrameReader(
                observed_probe,
                max_frame_bytes=64,
                max_buffer_bytes=64,
                max_probe_bytes=1,
            )

        server = self.make_server(
            lambda frame: frame.upper(),
            reader_factory=observed_reader_factory,
        )
        client = None
        try:
            address = server.start()
            client = socket.create_connection(address, timeout=2.0)
            client.settimeout(2.0)
            client.sendall(b"\x02a")
            self.assertTrue(prefix_seen.wait(2.0))
            client.sendall(b"b\x01c")
            self.assertEqual(recv_exact(client, 5), b"\x02AB\x01C")
        finally:
            if client is not None:
                client.close()
            self.assertTrue(server.close())

    def test_clean_peer_half_close_drains_all_complete_frames(self):
        server = self.make_server(lambda frame: frame)
        client = None
        try:
            client = socket.create_connection(server.start(), timeout=2.0)
            client.settimeout(2.0)
            client.sendall(b"\x01a\x01b")
            client.shutdown(socket.SHUT_WR)
            self.assertEqual(recv_exact(client, 4), b"\x01a\x01b")
            self.assertEqual(client.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 0))
        finally:
            if client is not None:
                client.close()
            self.assertTrue(server.close())

    def test_connection_limit_rejects_excess_clients_without_dropping_first(self):
        server = self.make_server(lambda frame: frame, max_clients=1)
        first = second = None
        try:
            address = server.start()
            first = socket.create_connection(address, timeout=2.0)
            first.settimeout(2.0)
            self.assertTrue(wait_until(lambda: server.active_connections == 1))
            second = socket.create_connection(address, timeout=2.0)
            second.settimeout(2.0)
            self.assertEqual(second.recv(1), b"")
            first.sendall(b"\x01a")
            self.assertEqual(recv_exact(first, 2), b"\x01a")
            self.assertEqual(server.active_connections, 1)
        finally:
            if second is not None:
                second.close()
            if first is not None:
                first.close()
            self.assertTrue(server.close())

    def test_capacity_rejection_does_not_invoke_reader_factory(self):
        factory_calls = []

        def counted_factory():
            factory_calls.append(True)
            return make_reader()

        server = self.make_server(
            lambda frame: frame,
            reader_factory=counted_factory,
            max_clients=1,
        )
        first = second = None
        try:
            address = server.start()
            first = socket.create_connection(address, timeout=2.0)
            first.settimeout(2.0)
            self.assertTrue(wait_until(lambda: server.active_connections == 1))
            self.assertEqual(len(factory_calls), 1)

            second = socket.create_connection(address, timeout=2.0)
            second.settimeout(2.0)
            self.assertEqual(second.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 1))
            self.assertEqual(len(factory_calls), 1)

            first.sendall(b"\x01a")
            self.assertEqual(recv_exact(first, 2), b"\x01a")
        finally:
            if second is not None:
                second.close()
            if first is not None:
                first.close()
            self.assertTrue(server.close())

    def test_blocked_reader_factory_does_not_block_accept_and_reserves_capacity(self):
        entered = threading.Event()
        release = threading.Event()
        calls_lock = threading.Lock()
        calls = []

        def controlled_factory():
            with calls_lock:
                calls.append(True)
                number = len(calls)
            if number == 1:
                entered.set()
                release.wait()
            return make_reader()

        server = self.make_server(
            lambda frame: frame.upper(),
            reader_factory=controlled_factory,
            max_clients=2,
        )
        first = second = third = None
        try:
            address = server.start()
            first = socket.create_connection(address, timeout=2.0)
            first.settimeout(2.0)
            self.assertTrue(entered.wait(2.0))

            second = socket.create_connection(address, timeout=2.0)
            second.settimeout(2.0)
            second.sendall(b"\x01b")
            self.assertEqual(recv_exact(second, 2), b"\x01B")
            self.assertTrue(wait_until(lambda: server.active_connections == 1))
            self.assertEqual(len(calls), 2)

            # The blocked first setup still consumes one capacity slot.
            third = socket.create_connection(address, timeout=2.0)
            third.settimeout(2.0)
            self.assertEqual(third.recv(1), b"")
            self.assertEqual(len(calls), 2)
        finally:
            release.set()
            for client in (third, second, first):
                if client is not None:
                    client.close()
            self.assertTrue(server.close(timeout_seconds=2.0))

    def test_reader_factory_failure_does_not_stop_accept_loop(self):
        factory_calls = []

        def flaky_factory():
            factory_calls.append(True)
            if len(factory_calls) == 1:
                raise RuntimeError("synthetic reader factory failure")
            return make_reader()

        server = self.make_server(
            lambda frame: frame.upper(),
            reader_factory=flaky_factory,
            # A failed setup must release its only reserved slot.
            max_clients=1,
        )
        first = second = None
        try:
            address = server.start()
            first = socket.create_connection(address, timeout=2.0)
            first.settimeout(2.0)
            self.assertEqual(first.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 0))
            self.assertEqual(len(factory_calls), 1)

            second = socket.create_connection(address, timeout=2.0)
            second.settimeout(2.0)
            second.sendall(b"\x01a")
            self.assertEqual(recv_exact(second, 2), b"\x01A")
            self.assertEqual(len(factory_calls), 2)
            self.assertEqual(server.active_connections, 1)
        finally:
            if second is not None:
                second.close()
            if first is not None:
                first.close()
            self.assertTrue(server.close())

    def test_reader_factory_cannot_share_one_reader_between_clients(self):
        shared_reader = make_reader()
        server = self.make_server(
            lambda frame: frame,
            reader_factory=lambda: shared_reader,
            max_clients=2,
        )
        first = second = None
        try:
            address = server.start()
            first = socket.create_connection(address, timeout=2.0)
            first.settimeout(2.0)
            self.assertTrue(wait_until(lambda: server.active_connections == 1))
            second = socket.create_connection(address, timeout=2.0)
            second.settimeout(2.0)
            self.assertEqual(second.recv(1), b"")
            first.sendall(b"\x01a")
            self.assertEqual(recv_exact(first, 2), b"\x01a")
            self.assertEqual(server.active_connections, 1)
        finally:
            if second is not None:
                second.close()
            if first is not None:
                first.close()
            self.assertTrue(server.close())

    def test_invalid_handler_response_closes_only_that_connection(self):
        server = self.make_server(lambda frame: bytearray(frame))
        client = None
        try:
            client = socket.create_connection(server.start(), timeout=2.0)
            client.settimeout(2.0)
            client.sendall(b"\x01a")
            self.assertEqual(client.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 0))
        finally:
            if client is not None:
                client.close()
            self.assertTrue(server.close())

    def test_handler_bytes_subclass_is_rejected_before_custom_hooks(self):
        hook_calls = []

        class HostileBytes(bytes):
            def __len__(self):
                hook_calls.append("len")
                raise AssertionError("custom length hook must not run")

        server = self.make_server(lambda frame: HostileBytes(frame))
        client = None
        try:
            client = socket.create_connection(server.start(), timeout=2.0)
            client.settimeout(2.0)
            client.sendall(b"\x01a")
            self.assertEqual(client.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 0))
            self.assertEqual(hook_calls, [])
        finally:
            if client is not None:
                client.close()
            self.assertTrue(server.close())

    def test_handler_failure_isolated_from_later_connections(self):
        calls = []

        def handler(frame):
            if frame == b"\x01x":
                raise RuntimeError("synthetic handler failure")
            calls.append(frame)
            return frame.upper()

        server = self.make_server(handler, max_clients=1)
        first = second = None
        try:
            address = server.start()
            first = socket.create_connection(address, timeout=2.0)
            first.settimeout(2.0)
            first.sendall(b"\x01x")
            self.assertEqual(first.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 0))

            second = socket.create_connection(address, timeout=2.0)
            second.settimeout(2.0)
            second.sendall(b"\x01a")
            self.assertEqual(recv_exact(second, 2), b"\x01A")
            self.assertEqual(calls, [b"\x01a"])
            self.assertEqual(server.active_connections, 1)
        finally:
            if second is not None:
                second.close()
            if first is not None:
                first.close()
            self.assertTrue(server.close())

    def test_close_reports_blocked_handler_and_can_be_retried(self):
        entered = threading.Event()
        release = threading.Event()

        def blocked_handler(frame):
            entered.set()
            release.wait()
            return frame

        server = self.make_server(blocked_handler)
        client = None
        try:
            client = socket.create_connection(server.start(), timeout=2.0)
            client.sendall(b"\x01a")
            self.assertTrue(entered.wait(2.0))
            self.assertFalse(server.close(timeout_seconds=1.0))
            release.set()
            self.assertTrue(server.close(timeout_seconds=2.0))
        finally:
            release.set()
            if client is not None:
                client.close()
            server.close(timeout_seconds=2.0)


    def test_close_reports_blocked_reader_factory_and_can_be_retried(self):
        entered = threading.Event()
        release = threading.Event()

        def blocked_factory():
            entered.set()
            release.wait()
            return make_reader()

        server = self.make_server(
            lambda frame: frame,
            reader_factory=blocked_factory,
        )
        client = None
        try:
            address = server.start()
            client = socket.create_connection(address, timeout=2.0)
            self.assertTrue(entered.wait(2.0))
            self.assertFalse(server.close(timeout_seconds=0.2))
            release.set()
            self.assertTrue(server.close(timeout_seconds=2.0))
            self.assertEqual(server.active_connections, 0)
        finally:
            release.set()
            if client is not None:
                client.close()
            server.close(timeout_seconds=2.0)


    def test_close_closes_pending_socket_before_factory_returns(self):
        entered = threading.Event()
        release = threading.Event()

        def blocked_factory():
            entered.set()
            release.wait()
            return make_reader()

        server = self.make_server(
            lambda frame: frame,
            reader_factory=blocked_factory,
        )
        client = None
        try:
            client = socket.create_connection(server.start(), timeout=2.0)
            client.settimeout(2.0)
            self.assertTrue(entered.wait(2.0))

            # close() must close the accepted socket even while caller code
            # is blocked, rather than waiting for the factory to return.
            self.assertFalse(server.close(timeout_seconds=0.2))
            self.assertEqual(client.recv(1), b"")

            release.set()
            self.assertTrue(server.close(timeout_seconds=2.0))
            self.assertEqual(server.active_connections, 0)
        finally:
            release.set()
            if client is not None:
                client.close()
            server.close(timeout_seconds=2.0)

    def test_oversized_handler_response_closes_only_that_connection(self):
        server = self.make_server(
            lambda frame: frame.upper(),
            max_clients=2,
            max_write_bytes=2,
        )
        oversized = healthy = None
        try:
            address = server.start()
            oversized = socket.create_connection(address, timeout=2.0)
            oversized.settimeout(2.0)
            oversized.sendall(b"\x03abc")
            self.assertEqual(oversized.recv(1), b"")
            self.assertTrue(wait_until(lambda: server.active_connections == 0))

            healthy = socket.create_connection(address, timeout=2.0)
            healthy.settimeout(2.0)
            healthy.sendall(b"\x01a")
            self.assertEqual(recv_exact(healthy, 2), b"\x01A")
            self.assertEqual(server.active_connections, 1)
        finally:
            if healthy is not None:
                healthy.close()
            if oversized is not None:
                oversized.close()
            self.assertTrue(server.close())



if __name__ == "__main__":
    unittest.main()
