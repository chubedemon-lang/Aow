"""Regression for idle and partial-frame deadlines on a synthetic channel.

The one-byte framing below is test-only and does not describe the AOW protocol.
"""

import socket
import time
import unittest

from server.frame_reader import CallbackFrameReader
from server.socket_channel import SocketFrameChannel


class SocketChannelIdleTimeoutTests(unittest.TestCase):
    def _make_channel(self, frame_timeout=0.05):
        server_socket, peer_socket = socket.socketpair()
        reader = CallbackFrameReader(
            lambda prefix: None if not prefix else prefix[0] + 1,
            max_frame_bytes=64,
            max_buffer_bytes=64,
            max_probe_bytes=1,
        )
        channel = SocketFrameChannel(
            server_socket,
            reader,
            io_timeout_seconds=0.5,
            frame_timeout_seconds=frame_timeout,
            max_read_chunk_bytes=16,
            max_write_bytes=64,
        )
        return channel, peer_socket

    def test_idle_frame_timeout_does_not_poison_later_frame(self):
        channel, peer_socket = self._make_channel()
        try:
            with self.assertRaises(socket.timeout):
                channel.receive_frame()

            # An idle timeout must not pin the channel to an expired deadline.
            peer_socket.sendall(bytes((1,)) + b"x")
            self.assertEqual(channel.receive_frame(), bytes((1,)) + b"x")
        finally:
            channel.close()
            peer_socket.close()

    def test_partial_frame_timeout_keeps_original_deadline(self):
        channel, peer_socket = self._make_channel(frame_timeout=0.08)
        try:
            # The synthetic probe expects four bytes; only two arrive.
            peer_socket.sendall(bytes((3,)) + b"x")
            with self.assertRaises(socket.timeout):
                channel.receive_frame()

            # The partial frame still owns its original deadline. A retry
            # must not silently grant it a fresh timeout window.
            started = time.monotonic()
            with self.assertRaises(socket.timeout):
                channel.receive_frame()
            self.assertLess(time.monotonic() - started, 0.03)
        finally:
            channel.close()
            peer_socket.close()


    def test_truncated_partial_frame_eof_clears_deadline_and_is_terminal(self):
        from server.frame_reader import TruncatedFrame

        channel, peer_socket, reader = self._make_channel(frame_timeout=0.2)
        try:
            # The synthetic frame needs four bytes; EOF arrives after two.
            peer_socket.sendall(bytes((3,)) + b"x")
            peer_socket.shutdown(socket.SHUT_WR)

            with self.assertRaises(TruncatedFrame):
                channel.receive_frame()

            self.assertTrue(channel.read_eof)
            self.assertIsNone(channel._pending_frame_deadline)
            self.assertEqual(reader.available, 2)
            self.assertIsNone(channel.receive_frame())
        finally:
            channel.close()
            peer_socket.close()


if __name__ == "__main__":
    unittest.main()
