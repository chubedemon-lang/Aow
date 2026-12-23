"""Per-instance isolation for synthetic decoder ingress-limit failures.

This verifies generic decoder resource-boundary behavior only; it does not
establish any AOW wire format or APK compatibility.
"""
import unittest

from server.offline_frame_probe import FrameDecodeError, FrameSpec, LengthFrameDecoder


class OfflineFrameProbeChunkLimitIsolationTests(unittest.TestCase):
    def test_oversized_chunk_only_poisoned_decoder_instance(self):
        spec = FrameSpec(1, "big", max_payload=8, max_chunk_bytes=2)
        oversized = LengthFrameDecoder(spec)
        healthy = LengthFrameDecoder(spec)

        with self.assertRaisesRegex(FrameDecodeError, "input chunk exceeds maximum"):
            oversized.feed(b"abc")
        self.assertEqual(oversized.pending_bytes, 0)
        with self.assertRaisesRegex(FrameDecodeError, "failed"):
            oversized.feed(b"")

        self.assertEqual(healthy.feed(b"\\x02"), [])
        self.assertEqual(healthy.pending_bytes, 1)
        self.assertEqual(healthy.feed(b"ok"), [b"ok"])
        healthy.finish()


if __name__ == "__main__":
    unittest.main()
