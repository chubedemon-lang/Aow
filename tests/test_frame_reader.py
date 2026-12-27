"""Tests for generic callback-driven framing; no AOW header is assumed."""
import unittest

from server.frame_reader import (
    CallbackFrameReader,
    FrameProbeLimitExceeded,
    FrameReaderReentrancyError,
    FrameTooLarge,
    InvalidFrameSize,
    TruncatedFrame,
)
from server.stream_buffer import StreamClosedError


def one_byte_synthetic_probe(prefix):
    """Test-only synthetic format: first byte is body length."""
    if not prefix:
        return None
    return prefix[0] + 1


class CallbackFrameReaderTests(unittest.TestCase):
    def test_fragmented_frame_waits_without_consuming(self):
        reader = CallbackFrameReader(one_byte_synthetic_probe)
        reader.feed(b"\x03a")
        self.assertIsNone(reader.read_frame())
        self.assertEqual(reader.available, 2)
        reader.feed(b"bc")
        self.assertEqual(reader.read_frame(), b"\x03abc")
        self.assertEqual(reader.available, 0)

    def test_coalesced_frames_are_returned_one_at_a_time(self):
        reader = CallbackFrameReader(one_byte_synthetic_probe)
        reader.feed(b"\x01A\x02BC")
        self.assertEqual(reader.read_frame(), b"\x01A")
        self.assertEqual(reader.read_frame(), b"\x02BC")
        self.assertIsNone(reader.read_frame())

    def test_partial_body_at_eof_reports_expected_size_without_consuming(self):
        reader = CallbackFrameReader(one_byte_synthetic_probe)
        reader.feed(b"\x03a")
        reader.close()
        with self.assertRaises(TruncatedFrame) as caught:
            reader.read_frame()
        self.assertEqual((caught.exception.expected, caught.exception.available), (4, 2))
        self.assertEqual(reader.available, 2)

    def test_incomplete_prefix_at_eof_is_reported(self):
        def two_byte_probe(prefix):
            if len(prefix) < 2:
                return None
            return int.from_bytes(prefix[:2], "big") + 2

        reader = CallbackFrameReader(two_byte_probe, max_probe_bytes=2)
        reader.feed(b"\x00")
        self.assertIsNone(reader.read_frame())
        reader.close()
        with self.assertRaises(TruncatedFrame) as caught:
            reader.read_frame()
        self.assertIsNone(caught.exception.expected)
        self.assertEqual(caught.exception.available, 1)

    def test_oversized_frame_is_rejected_without_consuming(self):
        reader = CallbackFrameReader(
            one_byte_synthetic_probe,
            max_frame_bytes=8,
            max_buffer_bytes=16,
        )
        reader.feed(b"\xff")
        with self.assertRaises(FrameTooLarge) as caught:
            reader.read_frame()
        self.assertEqual((caught.exception.requested, caught.exception.limit), (256, 8))
        self.assertEqual(reader.available, 1)

    def test_invalid_probe_sizes_are_rejected(self):
        for value in (0, -1, True, 1.5, "4"):
            with self.subTest(value=repr(value)):
                reader = CallbackFrameReader(lambda _prefix, result=value: result)
                reader.feed(b"x")
                with self.assertRaises(InvalidFrameSize):
                    reader.read_frame()
                self.assertEqual(reader.available, 1)

    def test_probe_limit_prevents_unbounded_header_wait(self):
        reader = CallbackFrameReader(
            lambda _prefix: None,
            max_probe_bytes=2,
            max_buffer_bytes=8,
        )
        reader.feed(b"ab")
        with self.assertRaises(FrameProbeLimitExceeded) as caught:
            reader.read_frame()
        self.assertEqual((caught.exception.available, caught.exception.limit), (2, 2))
        self.assertEqual(reader.available, 2)

    def test_probe_exception_does_not_consume_input(self):
        def broken_probe(_prefix):
            raise RuntimeError("synthetic probe failure")

        reader = CallbackFrameReader(broken_probe)
        reader.feed(b"abc")
        with self.assertRaisesRegex(RuntimeError, "synthetic probe failure"):
            reader.read_frame()
        self.assertEqual(reader.available, 3)

    def test_reentrant_probe_is_rejected_without_consuming_and_guard_resets(self):
        state = {"reenter": True}
        reader = None

        def reentrant_probe(prefix):
            if state["reenter"]:
                state["reenter"] = False
                return reader.read_frame()
            return prefix[0] + 1

        reader = CallbackFrameReader(reentrant_probe)
        reader.feed(b"\x01A")

        with self.assertRaises(FrameReaderReentrancyError):
            reader.read_frame()

        self.assertEqual(reader.available, 2)
        self.assertEqual(reader.read_frame(), b"\x01A")
        self.assertEqual(reader.available, 0)

    def test_probe_cannot_feed_or_close_reader_and_guard_resets(self):
        for operation in ("feed", "close"):
            with self.subTest(operation=operation):
                state = {"mutate": True}
                reader = None

                def probe(prefix):
                    if state["mutate"]:
                        if operation == "feed":
                            reader.feed(b"X")
                        else:
                            reader.close()
                    return prefix[0] + 1

                reader = CallbackFrameReader(probe)
                reader.feed(b"\x01A")

                with self.assertRaises(FrameReaderReentrancyError):
                    reader.read_frame()

                self.assertEqual(reader.available, 2)
                self.assertFalse(reader.closed)
                state["mutate"] = False
                self.assertEqual(reader.read_frame(), b"\x01A")
                self.assertEqual(reader.available, 0)

    def test_close_is_idempotent_and_complete_frames_remain_readable(self):
        reader = CallbackFrameReader(one_byte_synthetic_probe)
        reader.feed(b"\x01A\x02BC")

        reader.close()
        reader.close()

        self.assertTrue(reader.closed)
        self.assertEqual(reader.read_frame(), b"\x01A")
        self.assertEqual(reader.read_frame(), b"\x02BC")
        self.assertIsNone(reader.read_frame())
        self.assertEqual(reader.available, 0)

    def test_feed_after_close_is_rejected_without_changing_buffer(self):
        reader = CallbackFrameReader(one_byte_synthetic_probe)
        reader.feed(b"\x01A")
        reader.close()

        for chunk in (b"", b"\x01B"):
            with self.subTest(chunk=chunk), self.assertRaises(StreamClosedError):
                reader.feed(chunk)

        self.assertEqual(reader.available, 2)
        self.assertEqual(reader.read_frame(), b"\x01A")
        self.assertIsNone(reader.read_frame())

    def test_invalid_limits_are_rejected(self):
        for kwargs in (
            {"max_frame_bytes": 0},
            {"max_buffer_bytes": True},
            {"max_probe_bytes": -1},
            {"max_frame_bytes": 9, "max_buffer_bytes": 8},
            {"max_probe_bytes": 9, "max_buffer_bytes": 8},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                CallbackFrameReader(one_byte_synthetic_probe, **kwargs)

        with self.assertRaises(TypeError):
            CallbackFrameReader(None)

    def test_probe_receives_immutable_prefix_capped_at_configured_limit(self):
        observed = []

        def probe(prefix):
            observed.append(prefix)
            return None

        reader = CallbackFrameReader(
            probe,
            max_probe_bytes=3,
            max_buffer_bytes=16,
        )
        reader.feed(b"abcdefgh")
        with self.assertRaises(FrameProbeLimitExceeded):
            reader.read_frame()

        self.assertEqual(observed, [b"abc"])
        self.assertIs(type(observed[0]), bytes)
        self.assertEqual(reader.available, 8)

    def test_probe_is_not_called_again_after_limit_error_without_new_input(self):
        calls = []

        def probe(prefix):
            calls.append(prefix)
            return None

        reader = CallbackFrameReader(
            probe,
            max_probe_bytes=2,
            max_buffer_bytes=8,
        )
        reader.feed(b"ab")
        for _ in range(2):
            with self.assertRaises(FrameProbeLimitExceeded):
                reader.read_frame()

        self.assertEqual(calls, [b"ab", b"ab"])
        self.assertEqual(reader.available, 2)

    def test_complete_frame_is_drained_before_truncated_tail_is_reported(self):
        reader = CallbackFrameReader(one_byte_synthetic_probe)
        complete = b"\x01A"
        truncated_tail = b"\x03xy"
        reader.feed(complete + truncated_tail)
        reader.close()

        self.assertEqual(reader.read_frame(), complete)
        self.assertEqual(reader.available, len(truncated_tail))

        with self.assertRaises(TruncatedFrame) as caught:
            reader.read_frame()
        self.assertEqual(
            (caught.exception.expected, caught.exception.available),
            (4, len(truncated_tail)),
        )
        # The incomplete next frame remains intact for diagnostics; it is
        # never consumed merely because a preceding frame was complete.
        self.assertEqual(reader.available, len(truncated_tail))

        # Repeated reads at EOF must be deterministic and non-consuming.
        with self.assertRaises(TruncatedFrame) as repeated:
            reader.read_frame()
        self.assertEqual(
            (repeated.exception.expected, repeated.exception.available),
            (caught.exception.expected, caught.exception.available),
        )
        self.assertEqual(reader.available, len(truncated_tail))

    def test_probe_limit_reports_total_buffered_bytes_but_only_exposes_prefix(self):
        observed = []

        def probe(prefix):
            observed.append(prefix)
            return None

        reader = CallbackFrameReader(
            probe,
            max_probe_bytes=3,
            max_buffer_bytes=16,
        )
        reader.feed(b"abcdefgh")

        with self.assertRaises(FrameProbeLimitExceeded) as caught:
            reader.read_frame()

        self.assertEqual(caught.exception.available, 8)
        self.assertEqual(caught.exception.limit, 3)
        self.assertEqual(observed, [b"abc"])
        self.assertEqual(reader.available, 8)


    def test_eof_at_probe_limit_reports_truncation_and_preserves_all_bytes(self):
        observed = []

        def probe(prefix):
            observed.append(prefix)
            return None

        reader = CallbackFrameReader(
            probe,
            max_probe_bytes=3,
            max_buffer_bytes=16,
        )
        reader.feed(b"abcdefgh")
        reader.close()

        with self.assertRaises(TruncatedFrame) as caught:
            reader.read_frame()

        self.assertIsNone(caught.exception.expected)
        self.assertEqual(caught.exception.available, 8)
        self.assertEqual(observed, [b"abc"])
        self.assertEqual(reader.available, 8)


    def test_probe_cannot_swallow_reentrancy_errors_and_mutate_reader(self):
        for operation in ("feed", "close"):
            with self.subTest(operation=operation):
                swallowed = []
                reader = None

                def probe(prefix):
                    try:
                        if operation == "feed":
                            reader.feed(b"X")
                        else:
                            reader.close()
                    except FrameReaderReentrancyError:
                        swallowed.append(operation)
                    return prefix[0] + 1

                reader = CallbackFrameReader(probe)
                reader.feed(b"\x01A")

                self.assertEqual(reader.read_frame(), b"\x01A")
                self.assertEqual(swallowed, [operation])
                self.assertFalse(reader.closed)
                self.assertEqual(reader.available, 0)

                # The failed callback-side mutation must not poison the reader.
                reader.feed(b"\x01B")
                self.assertEqual(reader.read_frame(), b"\x01B")
                self.assertEqual(reader.available, 0)


    def test_probe_exception_preserves_input_and_allows_retry(self):
        calls = []

        def flaky_probe(prefix):
            calls.append(prefix)
            if len(calls) == 1:
                raise RuntimeError("synthetic transient probe failure")
            return prefix[0] + 1

        reader = CallbackFrameReader(flaky_probe, max_probe_bytes=1)
        reader.feed(b"\x01A")

        with self.assertRaisesRegex(RuntimeError, "synthetic transient probe failure"):
            reader.read_frame()

        self.assertEqual(reader.available, 2)
        self.assertEqual(calls, [b"\x01"])

        # The finally-reset reentrancy guard permits a deterministic retry.
        self.assertEqual(reader.read_frame(), b"\x01A")
        self.assertEqual(reader.available, 0)
        self.assertEqual(calls, [b"\x01", b"\x01"])


if __name__ == "__main__":
    unittest.main()
