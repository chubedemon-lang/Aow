"""Tests for generic byte-stream buffering, not an AOW frame decoder."""
import unittest

from server.stream_buffer import (
    BoundedStreamBuffer,
    BufferLimitExceeded,
    NeedMoreData,
    StreamClosedError,
    UnexpectedStreamEOF,
)


class BoundedStreamBufferTests(unittest.TestCase):
    def test_fragmented_input_is_read_only_after_complete(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=8)
        self.assertEqual(buffer.feed(b"ab"), 2)
        with self.assertRaises(NeedMoreData) as caught:
            buffer.read_exact(4)
        self.assertEqual((caught.exception.needed, caught.exception.available), (4, 2))
        self.assertEqual(buffer.available, 2)
        buffer.feed(b"cd")
        self.assertEqual(buffer.read_exact(4), b"abcd")
        self.assertEqual(buffer.available, 0)

    def test_coalesced_chunks_can_be_consumed_as_separate_records(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=16)
        buffer.feed(b"oneTWOthree")
        self.assertEqual(buffer.read_exact(3), b"one")
        self.assertEqual(buffer.read_exact(3), b"TWO")
        self.assertEqual(buffer.read_exact(5), b"three")
        self.assertEqual(buffer.available, 0)

    def test_peek_does_not_consume_and_discard_is_exact(self):
        buffer = BoundedStreamBuffer()
        buffer.feed(b"abcdef")
        self.assertEqual(buffer.peek(3), b"abc")
        self.assertEqual(buffer.available, 6)
        self.assertEqual(buffer.discard(2), 2)
        self.assertEqual(buffer.read_exact(2), b"cd")
        self.assertEqual(buffer.read_available(), b"ef")

    def test_overflow_is_atomic_and_existing_bytes_are_preserved(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=4)
        buffer.feed(b"abc")
        with self.assertRaises(BufferLimitExceeded) as caught:
            buffer.feed(b"de")
        self.assertEqual(
            (caught.exception.requested, caught.exception.available, caught.exception.limit),
            (2, 3, 4),
        )
        self.assertEqual(buffer.peek(3), b"abc")
        buffer.feed(b"d")
        self.assertEqual(buffer.read_exact(4), b"abcd")

    def test_multibyte_memoryview_capacity_uses_nbytes(self):
        # len(view) is the number of 32-bit elements (2), while nbytes is 8.
        view = memoryview(bytearray(b"abcdefgh")).cast("I")
        self.assertEqual(len(view), 2)
        self.assertEqual(view.nbytes, 8)

        buffer = BoundedStreamBuffer(max_buffer_bytes=8)
        buffer.feed(b"xy")
        with self.assertRaises(BufferLimitExceeded) as caught:
            buffer.feed(view)
        self.assertEqual(
            (caught.exception.requested, caught.exception.available, caught.exception.limit),
            (8, 2, 8),
        )
        self.assertEqual(buffer.read_available(), b"xy")

    def test_multibyte_memoryview_is_snapshotted_as_raw_bytes(self):
        source = bytearray(b"abcdefgh")
        view = memoryview(source).cast("I")
        buffer = BoundedStreamBuffer(max_buffer_bytes=8)
        self.assertEqual(buffer.feed(view), 8)
        source[:] = b"ABCDEFGH"
        self.assertEqual(buffer.read_exact(8), b"abcdefgh")

    def test_close_allows_draining_then_reports_unexpected_eof(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=4)
        buffer.feed(b"ab")
        buffer.close()
        self.assertTrue(buffer.closed)
        self.assertEqual(buffer.read_exact(2), b"ab")
        with self.assertRaises(UnexpectedStreamEOF) as caught:
            buffer.read_exact(1)
        self.assertEqual((caught.exception.needed, caught.exception.available), (1, 0))
        self.assertEqual(buffer.available, 0)

    def test_close_with_partial_data_does_not_consume_on_short_read(self):
        buffer = BoundedStreamBuffer()
        buffer.feed(b"abc")
        buffer.close()
        with self.assertRaises(UnexpectedStreamEOF):
            buffer.read_exact(4)
        self.assertEqual(buffer.peek(3), b"abc")

    def test_feed_after_close_is_rejected_even_for_empty_chunk(self):
        buffer = BoundedStreamBuffer()
        buffer.close()
        with self.assertRaises(StreamClosedError):
            buffer.feed(b"")
        with self.assertRaises(StreamClosedError):
            buffer.feed(b"x")

    def test_read_available_limit_and_zero(self):
        buffer = BoundedStreamBuffer()
        buffer.feed(b"abcdef")
        self.assertEqual(buffer.read_available(0), b"")
        self.assertEqual(buffer.read_available(2), b"ab")
        self.assertEqual(buffer.read_available(99), b"cdef")

    def test_bytes_like_inputs_are_snapshotted(self):
        source = bytearray(b"abcd")
        buffer = BoundedStreamBuffer()
        buffer.feed(source)
        source[:] = b"WXYZ"
        self.assertEqual(buffer.read_exact(4), b"abcd")

        strided = memoryview(bytearray(b"a-b-c-d"))[::2]
        buffer.feed(strided)
        self.assertEqual(buffer.read_exact(4), b"abcd")

    def test_empty_reads_and_empty_chunks(self):
        buffer = BoundedStreamBuffer()
        self.assertEqual(buffer.feed(b""), 0)
        self.assertEqual(buffer.peek(0), b"")
        self.assertEqual(buffer.read_exact(0), b"")
        self.assertEqual(buffer.read_available(), b"")

    def test_rejects_invalid_constructor_values_and_counts(self):
        for value in (0, -1, True, 1.5, "8", None):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                BoundedStreamBuffer(value)

        buffer = BoundedStreamBuffer()
        for value in (-1, True, 1.5, "1", None):
            with self.subTest(value=repr(value)), self.assertRaises(ValueError):
                buffer.peek(value)
        with self.assertRaises(TypeError):
            buffer.feed("not bytes")

    def test_rejects_bytes_subclasses_before_running_snapshot_hooks(self):
        class HostileBytearray(bytearray):
            def __len__(self):
                raise AssertionError("custom length hook must not run")

            def __bytes__(self):
                raise AssertionError("custom bytes hook must not run")

        class HostileBytes(bytes):
            def __len__(self):
                raise AssertionError("custom length hook must not run")

            def __bytes__(self):
                raise AssertionError("custom bytes hook must not run")

        for payload in (HostileBytearray(b"abc"), HostileBytes(b"abc")):
            with self.subTest(payload_type=type(payload).__name__):
                buffer = BoundedStreamBuffer()
                with self.assertRaises(TypeError):
                    buffer.feed(payload)
                self.assertEqual(buffer.available, 0)

    def test_read_exact_underflow_does_not_partially_consume(self):
        buffer = BoundedStreamBuffer()
        buffer.feed(b"abc")
        with self.assertRaises(NeedMoreData):
            buffer.read_exact(4)
        self.assertEqual(buffer.read_available(), b"abc")

    def test_released_memoryview_is_rejected_without_mutating_buffer(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=4)
        buffer.feed(b"ab")
        view = memoryview(bytearray(b"cd"))
        view.release()

        with self.assertRaises(ValueError):
            buffer.feed(view)

        self.assertEqual(buffer.available, 2)
        self.assertEqual(buffer.read_available(), b"ab")


    def test_every_fragmentation_preserves_the_same_stream_bytes(self):
        payload = b"alpha|beta|gamma"
        # Every possible partition of this short byte stream is exercised.
        # A bit set at boundary i means the transport split after byte i.
        for mask in range(1 << (len(payload) - 1)):
            with self.subTest(mask=mask):
                buffer = BoundedStreamBuffer(max_buffer_bytes=len(payload))
                start = 0
                for boundary in range(1, len(payload)):
                    if mask & (1 << (boundary - 1)):
                        self.assertEqual(
                            buffer.feed(payload[start:boundary]),
                            boundary - start,
                        )
                        start = boundary
                self.assertEqual(
                    buffer.feed(payload[start:]),
                    len(payload) - start,
                )
                self.assertEqual(buffer.available, len(payload))
                self.assertEqual(buffer.read_exact(6), b"alpha|")
                self.assertEqual(buffer.read_exact(4), b"beta")
                self.assertEqual(buffer.read_exact(6), b"|gamma")
                self.assertEqual(buffer.available, 0)

    def test_coalesced_records_survive_partial_drain_and_next_feed(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=12)
        self.assertEqual(buffer.feed(b"oneTWO"), 6)
        self.assertEqual(buffer.read_exact(3), b"one")
        self.assertEqual(buffer.feed(b"three"), 5)
        self.assertEqual(buffer.read_exact(3), b"TWO")
        self.assertEqual(buffer.read_exact(5), b"three")
        self.assertEqual(buffer.available, 0)


    def test_capacity_is_reusable_after_partial_drain(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=6)
        self.assertEqual(buffer.feed(b"abcdef"), 6)
        self.assertEqual(buffer.read_exact(4), b"abcd")
        # Capacity limits currently buffered bytes, not lifetime bytes fed.
        self.assertEqual(buffer.feed(b"WXYZ"), 4)
        self.assertEqual(buffer.available, 6)
        self.assertEqual(buffer.read_exact(6), b"efWXYZ")
        self.assertEqual(buffer.available, 0)


    def test_close_is_idempotent_and_remaining_bytes_drain_in_order(self):
        buffer = BoundedStreamBuffer(max_buffer_bytes=5)
        buffer.feed(b"abcde")
        self.assertEqual(buffer.read_exact(2), b"ab")

        buffer.close()
        buffer.close()

        self.assertEqual(buffer.read_available(1), b"c")
        self.assertEqual(buffer.read_exact(2), b"de")
        self.assertEqual(buffer.available, 0)
        with self.assertRaises(UnexpectedStreamEOF) as caught:
            buffer.read_exact(1)
        self.assertEqual((caught.exception.needed, caught.exception.available), (1, 0))

    def test_zero_length_operations_are_noops_after_eof(self):
        buffer = BoundedStreamBuffer()
        buffer.close()

        self.assertEqual(buffer.peek(0), b"")
        self.assertEqual(buffer.read_exact(0), b"")
        self.assertEqual(buffer.read_available(0), b"")
        self.assertEqual(buffer.discard(0), 0)
        self.assertEqual(buffer.available, 0)

        with self.assertRaises(UnexpectedStreamEOF):
            buffer.read_exact(1)


    def test_every_truncated_prefix_is_preserved_and_reported_at_eof(self):
        payload = b"header!!"
        for cut in range(len(payload)):
            with self.subTest(cut=cut):
                buffer = BoundedStreamBuffer(max_buffer_bytes=len(payload))
                prefix = payload[:cut]
                self.assertEqual(buffer.feed(prefix), cut)
                buffer.close()

                with self.assertRaises(UnexpectedStreamEOF) as caught:
                    buffer.read_exact(len(payload))
                self.assertEqual(
                    (caught.exception.needed, caught.exception.available),
                    (len(payload), cut),
                )
                self.assertEqual(buffer.available, cut)
                self.assertEqual(buffer.read_available(), prefix)
                self.assertEqual(buffer.available, 0)

                with self.assertRaises(UnexpectedStreamEOF):
                    buffer.read_exact(1)


if __name__ == "__main__":
    unittest.main()
