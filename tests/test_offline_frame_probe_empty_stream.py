"""Regression for EOF before the first byte in the generic frame probe.

This is synthetic transport behavior only; it does not describe AOW framing.
"""
import unittest

from server.offline_frame_probe import FrameDecodeError, FrameSpec, LengthFrameDecoder


class EmptyStreamEofTests(unittest.TestCase):
    def test_empty_stream_finishes_cleanly_and_eof_is_terminal(self):
        decoder = LengthFrameDecoder(FrameSpec(2, "big"))

        # Empty input is a no-op; EOF on a stream with no pending prefix is clean.
        self.assertEqual(decoder.feed(b""), [])
        self.assertEqual(decoder.pending_bytes, 0)
        decoder.finish()

        self.assertEqual(decoder.pending_bytes, 0)
        with self.assertRaisesRegex(FrameDecodeError, "already finished"):
            decoder.feed(b"")
        with self.assertRaisesRegex(FrameDecodeError, "already finished"):
            decoder.finish()


if __name__ == "__main__":
    unittest.main()
