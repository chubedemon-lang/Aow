"""Per-instance isolation tests for the generic synthetic frame decoder.

These tests establish connection-local decoder state only; they make no AOW
wire-format, handshake, or APK compatibility claim.
"""
import unittest

from server.offline_frame_probe import FrameDecodeError, FrameSpec, LengthFrameDecoder


class OfflineFrameProbeInstanceIsolationTests(unittest.TestCase):
    def test_interleaved_decoders_keep_independent_partial_buffers(self):
        spec = FrameSpec(1, "big")
        first = LengthFrameDecoder(spec)
        second = LengthFrameDecoder(spec)

        self.assertEqual(first.feed(b"\x02a"), [])
        self.assertEqual(first.pending_bytes, 2)

        self.assertEqual(second.feed(b"\x01z"), [b"z"])
        second.finish()

        self.assertEqual(first.pending_bytes, 2)
        self.assertEqual(first.feed(b"b"), [b"ab"])
        first.finish()

    def test_failure_in_one_decoder_does_not_poison_another(self):
        spec = FrameSpec(1, "big", max_payload=8)
        malformed = LengthFrameDecoder(spec)
        healthy = LengthFrameDecoder(spec)

        with self.assertRaisesRegex(FrameDecodeError, "invalid declared frame size"):
            malformed.feed(b"\xff")

        self.assertEqual(malformed.pending_bytes, 0)
        self.assertEqual(healthy.feed(b"\x02ok"), [b"ok"])
        healthy.finish()


if __name__ == "__main__":
    unittest.main()
