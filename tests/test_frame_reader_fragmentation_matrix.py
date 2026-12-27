"""Exhaustive chunk-boundary tests for the generic frame reader.

The one-byte test format is synthetic and does not describe AOW framing.
"""
import unittest

from server.frame_reader import CallbackFrameReader, TruncatedFrame


def synthetic_length_probe(prefix):
    if not prefix:
        return None
    return prefix[0] + 1


class FrameReaderFragmentationMatrixTests(unittest.TestCase):
    def test_two_coalesced_synthetic_frames_survive_every_chunk_partition(self):
        frames = (b"\\x03abc", b"\\x02XY")
        stream = b"".join(frames)

        # Each of the six inter-byte boundaries can either split a transport
        # chunk or remain inside it: all 2**6 possible chunkings are covered.
        for mask in range(1 << (len(stream) - 1)):
            with self.subTest(mask=mask):
                reader = CallbackFrameReader(
                    synthetic_length_probe,
                    max_frame_bytes=8,
                    max_buffer_bytes=16,
                    max_probe_bytes=1,
                )
                decoded = []
                start = 0

                for boundary in range(1, len(stream)):
                    if mask & (1 << (boundary - 1)):
                        reader.feed(stream[start:boundary])
                        start = boundary
                        while True:
                            frame = reader.read_frame()
                            if frame is None:
                                break
                            decoded.append(frame)

                reader.feed(stream[start:])
                while True:
                    frame = reader.read_frame()
                    if frame is None:
                        break
                    decoded.append(frame)

                reader.close()
                while True:
                    frame = reader.read_frame()
                    if frame is None:
                        break
                    decoded.append(frame)

                self.assertEqual(tuple(decoded), frames)
                self.assertEqual(reader.available, 0)

    def test_eof_at_every_byte_offset_preserves_only_the_incomplete_tail(self):
        frames = (b"\\x03abc", b"\\x02XY")
        stream = b"".join(frames)

        for cut in range(len(stream) + 1):
            with self.subTest(cut=cut):
                reader = CallbackFrameReader(
                    synthetic_length_probe,
                    max_frame_bytes=8,
                    max_buffer_bytes=16,
                    max_probe_bytes=1,
                )
                reader.feed(stream[:cut])
                reader.close()

                expected_complete = []
                offset = 0
                for frame in frames:
                    if cut >= offset + len(frame):
                        expected_complete.append(frame)
                        offset += len(frame)
                    else:
                        break
                expected_tail = stream[offset:cut]

                decoded = []
                truncated = None
                while True:
                    try:
                        frame = reader.read_frame()
                    except TruncatedFrame as error:
                        truncated = error
                        break
                    if frame is None:
                        break
                    decoded.append(frame)

                self.assertEqual(tuple(decoded), tuple(expected_complete))
                self.assertEqual(reader.available, len(expected_tail))

                if expected_tail:
                    self.assertIsNotNone(truncated)
                    self.assertEqual(truncated.available, len(expected_tail))
                    self.assertEqual(truncated.expected, expected_tail[0] + 1)
                else:
                    self.assertIsNone(truncated)


if __name__ == "__main__":
    unittest.main()
