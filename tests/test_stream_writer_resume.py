"""Regression tests for resumable generic stream writes after interruption."""

import unittest

from server.stream_writer import write_all


class StreamWriterResumeTests(unittest.TestCase):
    def test_interrupted_error_after_partial_progress_keeps_exact_offset(self):
        accepted = []
        calls = 0

        def send(view):
            nonlocal calls
            calls += 1
            if calls == 1:
                accepted.append(bytes(view[:2]))
                return 2
            if calls == 2:
                raise InterruptedError("synthetic signal interruption")
            accepted.append(bytes(view))
            return len(view)

        self.assertEqual(write_all(send, b"abcdef", max_bytes=6), 6)
        self.assertEqual(calls, 3)
        self.assertEqual(accepted, [b"ab", b"cdef"])
        self.assertEqual(b"".join(accepted), b"abcdef")


if __name__ == "__main__":
    unittest.main()
