"""Regression for idle and partial-frame deadlines on a synthetic channel.

The one-byte framing below is test-only and does not describe the AOW protocol.
"""

import socket
import unittest
from unittest.mock import patch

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
        return channel, peer_socket, reader

    def test_idle_frame_timeout_does_not_poison_later_frame(self):
        channel, peer_socket, _reader = self._make_channel()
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
        channel, peer_socket, reader = self._make_channel(frame_timeout=0.2)
        try:
            # The synthetic probe expects four bytes; only two arrive.
            peer_socket.sendall(bytes((3,)) + b"x")
            with patch(
                "server.socket_channel.time.monotonic",
                side_effect=[10.0, 10.02, 10.21],
            ), patch(
                "server.socket_channel.select.select",
                return_value=([channel._socket], [], []),
            ):
                with self.assertRaises(socket.timeout):
                    channel.receive_frame()

            self.assertEqual(reader.available, 2)
            self.assertEqual(reader._buffer.peek(2), bytes((3,)) + b"x")
            self.assertEqual(channel._pending_frame_deadline, 10.2)

            # A retry must reuse the expired deadline and fail before select().
            with patch(
                "server.socket_channel.time.monotonic",
                return_value=10.22,
            ), patch(
                "server.socket_channel.select.select",
                side_effect=AssertionError("expired deadline must not wait"),
            ):
                with self.assertRaises(socket.timeout):
                    channel.receive_frame()
            self.assertEqual(reader.available, 2)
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

    def test_clean_eof_without_partial_frame_clears_deadline_and_is_terminal(self):
        channel, peer_socket, reader = self._make_channel(frame_timeout=0.2)
        try:
            peer_socket.shutdown(socket.SHUT_WR)

            self.assertIsNone(channel.receive_frame())
            self.assertTrue(channel.read_eof)
            self.assertIsNone(channel._pending_frame_deadline)
            self.assertEqual(reader.available, 0)

            # EOF is terminal and repeated reads must not re-enter recv().
            with patch.object(
                channel._socket,
                "recv",
                side_effect=AssertionError("terminal EOF must not read again"),
            ):
                self.assertIsNone(channel.receive_frame())
        finally:
            channel.close()
            peer_socket.close()


if __name__ == "__main__":
    unittest.main()
