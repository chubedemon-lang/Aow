"""Regression tests for frame-probe reentrancy and exception recovery."""

import unittest

from server.frame_reader import CallbackFrameReader, FrameReaderReentrancyError


class FrameReaderProbeReentrancyTests(unittest.TestCase):
    def test_probe_cannot_feed_reader_and_reader_recovers(self):
        calls = []

        def probe(_prefix):
            calls.append(None)
            if len(calls) == 1:
                reader.feed(b"forbidden")
                return 1
            return 1

        reader = CallbackFrameReader(
            probe, max_frame_bytes=8, max_buffer_bytes=16, max_probe_bytes=4
        )
        reader.feed(b"A")

        with self.assertRaises(FrameReaderReentrancyError):
            reader.read_frame()

        self.assertEqual(reader.available, 1)
        self.assertEqual(reader.read_frame(), b"A")
        self.assertEqual(reader.available, 0)

    def test_probe_cannot_close_reader_and_reader_recovers(self):
        calls = []

        def probe(_prefix):
            calls.append(None)
            if len(calls) == 1:
                reader.close()
                return 1
            return 1

        reader = CallbackFrameReader(
            probe, max_frame_bytes=8, max_buffer_bytes=16, max_probe_bytes=4
        )
        reader.feed(b"B")

        with self.assertRaises(FrameReaderReentrancyError):
            reader.read_frame()

        self.assertFalse(reader.closed)
        self.assertEqual(reader.available, 1)
        self.assertEqual(reader.read_frame(), b"B")

    def test_probe_exception_does_not_leave_reader_locked(self):
        calls = []

        def probe(_prefix):
            calls.append(None)
            if len(calls) == 1:
                raise RuntimeError("synthetic probe failure")
            return 1

        reader = CallbackFrameReader(
            probe, max_frame_bytes=8, max_buffer_bytes=16, max_probe_bytes=4
        )
        reader.feed(b"C")

        with self.assertRaisesRegex(RuntimeError, "synthetic probe failure"):
            reader.read_frame()

        self.assertEqual(reader.available, 1)
        self.assertEqual(reader.read_frame(), b"C")
        self.assertEqual(reader.available, 0)


    def test_probe_cannot_recursively_read_and_reader_recovers(self):
        calls = []

        def probe(_prefix):
            calls.append(None)
            if len(calls) == 1:
                reader.read_frame()
            return 1

        reader = CallbackFrameReader(
            probe, max_frame_bytes=8, max_buffer_bytes=16, max_probe_bytes=4
        )
        reader.feed(b"D")

        with self.assertRaises(FrameReaderReentrancyError):
            reader.read_frame()

        self.assertEqual(reader.available, 1)
        self.assertEqual(reader.read_frame(), b"D")
        self.assertEqual(reader.available, 0)

    def test_probe_receives_immutable_bounded_prefix(self):
        observed = []

        def probe(prefix):
            observed.append(prefix)
            self.assertIs(type(prefix), bytes)
            self.assertLessEqual(len(prefix), 3)
            return 4

        reader = CallbackFrameReader(
            probe, max_frame_bytes=8, max_buffer_bytes=16, max_probe_bytes=3
        )
        reader.feed(b"EFGH")

        self.assertEqual(reader.read_frame(), b"EFGH")
        self.assertEqual(observed, [b"EFG"])


if __name__ == "__main__":
    unittest.main()
