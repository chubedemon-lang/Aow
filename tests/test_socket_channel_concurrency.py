"""Concurrency regressions for the generic socket frame channel."""

import socket
import threading
import unittest

from server.frame_reader import CallbackFrameReader
from server.socket_channel import SocketFrameChannel


def synthetic_probe(prefix):
    """Test-only format: first byte is the remaining body length."""
    if not prefix:
        return None
    return prefix[0] + 1


class SocketChannelReaderConcurrencyTests(unittest.TestCase):
    def test_concurrent_consumers_receive_distinct_complete_frames(self):
        local, peer = socket.socketpair()
        reader = CallbackFrameReader(
            synthetic_probe,
            max_frame_bytes=16,
            max_buffer_bytes=32,
            max_probe_bytes=1,
        )
        channel = SocketFrameChannel(
            local,
            reader,
            io_timeout_seconds=1.0,
            max_read_chunk_bytes=16,
        )
        start = threading.Barrier(3)
        results = []
        errors = []

        try:
            # Buffer both frames before either consumer starts. The channel's
            # single-consumer lock must assign each complete frame once.
            reader.feed(b"\x01A\x01B")

            def consume():
                try:
                    start.wait(timeout=1.0)
                    results.append(channel.receive_frame())
                except BaseException as exc:
                    errors.append(exc)

            workers = [
                threading.Thread(target=consume),
                threading.Thread(target=consume),
            ]
            for worker in workers:
                worker.start()
            start.wait(timeout=1.0)
            for worker in workers:
                worker.join(timeout=1.0)

            self.assertFalse(any(worker.is_alive() for worker in workers))
            self.assertEqual(errors, [])
            self.assertCountEqual(results, [b"\x01A", b"\x01B"])
            self.assertEqual(reader.available, 0)
        finally:
            channel.close()
            peer.close()


    def test_concurrent_writes_are_not_interleaved(self):
        local, peer = socket.socketpair()
        peer.settimeout(2.0)
        reader = CallbackFrameReader(
            synthetic_probe,
            max_frame_bytes=16,
            max_buffer_bytes=32,
            max_probe_bytes=1,
        )
        channel = SocketFrameChannel(
            local,
            reader,
            io_timeout_seconds=2.0,
            max_write_bytes=4096,
        )
        payload_a = b"A" * 65536
        payload_b = b"B" * 65536
        start = threading.Barrier(3)
        received = bytearray()
        errors = []

        def consume_peer():
            try:
                while len(received) < len(payload_a) + len(payload_b):
                    chunk = peer.recv(8192)
                    if not chunk:
                        raise AssertionError("unexpected peer EOF")
                    received.extend(chunk)
            except BaseException as exc:
                errors.append(exc)

        def send(payload):
            try:
                start.wait(timeout=2.0)
                self.assertEqual(channel.send_bytes(payload), len(payload))
            except BaseException as exc:
                errors.append(exc)

        receiver = threading.Thread(target=consume_peer)
        writers = [
            threading.Thread(target=send, args=(payload_a,)),
            threading.Thread(target=send, args=(payload_b,)),
        ]

        try:
            receiver.start()
            for worker in writers:
                worker.start()
            start.wait(timeout=2.0)

            for worker in writers:
                worker.join(timeout=3.0)
            receiver.join(timeout=3.0)

            self.assertFalse(any(worker.is_alive() for worker in writers))
            self.assertFalse(receiver.is_alive())
            self.assertEqual(errors, [])
            actual = bytes(received)
            self.assertIn(actual, (
                payload_a + payload_b,
                payload_b + payload_a,
            ))
        finally:
            channel.close()
            peer.close()


if __name__ == "__main__":
    unittest.main()
