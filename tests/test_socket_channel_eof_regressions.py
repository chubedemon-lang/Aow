"""Regression tests for complete frames preceding a truncated EOF tail.

These tests use only a local socketpair and a deliberately synthetic frame
probe. They do not encode or assert any AOW wire format.
"""

import socket
import unittest

from server.frame_reader import CallbackFrameReader, TruncatedFrame
from server.socket_channel import SocketFrameChannel


def _synthetic_probe(prefix):
    if not prefix:
        return None
    return prefix[0] + 1


class CompleteBeforeTruncatedEofTests(unittest.TestCase):
    def test_complete_frame_is_delivered_before_truncated_tail_is_reported(self):
        local, peer = socket.socketpair()
        reader = CallbackFrameReader(
            _synthetic_probe,
            max_frame_bytes=64,
            max_buffer_bytes=64,
            max_probe_bytes=1,
        )
        channel = SocketFrameChannel(
            local,
            reader,
            io_timeout_seconds=0.2,
            max_read_chunk_bytes=16,
            max_write_bytes=32,
        )
        try:
            # One complete synthetic frame followed by an incomplete one.
            peer.sendall(b"\\x01A\\x03b")
            peer.shutdown(socket.SHUT_WR)

            self.assertEqual(channel.receive_frame(), b"\\x01A")
            self.assertFalse(channel.read_eof)

            with self.assertRaises(TruncatedFrame) as caught:
                channel.receive_frame()

            self.assertEqual(
                (caught.exception.expected, caught.exception.available),
                (4, 2),
            )
            self.assertEqual(reader.available, 2)
            self.assertTrue(reader.closed)
            self.assertTrue(channel.read_eof)
            self.assertIsNone(channel.receive_frame())
        finally:
            channel.close()
            peer.close()


if __name__ == "__main__":
    unittest.main()
