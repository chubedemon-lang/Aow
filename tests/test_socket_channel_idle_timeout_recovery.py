"""Regression for idle frame-deadline recovery on a synthetic socket channel.

The one-byte framing below is test-only and does not describe the AOW protocol.
"""

import socket
import unittest

from server.frame_reader import CallbackFrameReader
from server.socket_channel import SocketFrameChannel


class SocketChannelIdleTimeoutTests(unittest.TestCase):
    def test_idle_frame_timeout_does_not_poison_later_frame(self):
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
            frame_timeout_seconds=0.05,
            max_read_chunk_bytes=16,
            max_write_bytes=64,
        )
        try:
            with self.assertRaises(socket.timeout):
                channel.receive_frame()

            # No bytes were received before the first deadline. A later frame
            # must get a fresh deadline instead of inheriting the expired one.
            peer_socket.sendall(b"\\x01x")
            self.assertEqual(channel.receive_frame(), b"\\x01x")
        finally:
            channel.close()
            peer_socket.close()


if __name__ == "__main__":
    unittest.main()
