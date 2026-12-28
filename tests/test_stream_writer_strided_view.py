"""Regression tests for logical memoryview bytes across partial writes.

These tests exercise only the generic stream writer; they do not define AOW
framing or packet semantics.
"""
import array
import unittest

from server.stream_writer import write_all


class StridedMemoryviewWriteTests(unittest.TestCase):
    def test_partial_writes_resume_over_logical_bytes_of_strided_view(self):
        source = array.array("I", [0x01020304, 0x05060708, 0x090A0B0C])
        payload = memoryview(source)[::2]
        expected = payload.tobytes()
        calls = []
        accepted = []

        def send(view):
            chunk = bytes(view)
            calls.append(chunk)
            if len(calls) == 1:
                count = 3
            elif len(calls) == 2:
                raise InterruptedError()
            elif len(calls) == 3:
                count = 2
            else:
                count = len(view)
            accepted.append(chunk[:count])
            return count

        self.assertEqual(
            write_all(send, payload, max_bytes=payload.nbytes),
            len(expected),
        )
        self.assertEqual(b"".join(accepted), expected)
        self.assertEqual(calls[1], expected[3:])
        self.assertEqual(calls[2], expected[3:])
        self.assertEqual(calls[3], expected[5:])


if __name__ == "__main__":
    unittest.main()
