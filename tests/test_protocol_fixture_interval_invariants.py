"""Exhaustive invariants for redacted frame/I/O interval correlation."""

import itertools
import unittest

from tools.protocol_fixture_audit import _summarize_candidate_event_overlaps


def compositions(total):
    """Yield every ordered positive-integer partition of total."""
    if total == 0:
        yield ()
        return
    for mask in range(1 << (total - 1)):
        parts = []
        start = 0
        for boundary in range(total - 1):
            if mask & (1 << boundary):
                parts.append(boundary + 1 - start)
                start = boundary + 1
        parts.append(total - start)
        yield tuple(parts)


def cumulative_ends(parts):
    offset = 0
    ends = []
    for size in parts:
        offset += size
        ends.append(offset)
    return ends


class CandidateIntervalSweepInvariantTests(unittest.TestCase):
    def test_exhaustive_small_partitions_match_brute_force(self):
        # Compare the linear sweep with an independent O(F*E) interval oracle.
        # This validates bookkeeping only; I/O calls are not packet boundaries.
        for total in range(1, 8):
            for frame_parts, event_parts in itertools.product(
                compositions(total), repeat=2
            ):
                frame_ends = cumulative_ends(frame_parts)
                event_ends = cumulative_ends(event_parts)
                events = []
                offset = 0
                for length in event_parts:
                    events.append({
                        "direction": "server_to_client",
                        "offset": offset,
                        "length": length,
                    })
                    offset += length

                result = _summarize_candidate_event_overlaps(
                    frame_ends,
                    events,
                    direction="server_to_client",
                    schema_version=2,
                    candidate_complete=True,
                )

                frame_starts = [0] + frame_ends[:-1]
                event_starts = [0] + event_ends[:-1]
                overlaps = [
                    [
                        frame_starts[i] < event_ends[j]
                        and event_starts[j] < frame_ends[i]
                        for j in range(len(event_parts))
                    ]
                    for i in range(len(frame_parts))
                ]
                frame_counts = [sum(row) for row in overlaps]
                event_counts = [
                    sum(overlaps[i][j] for i in range(len(frame_parts)))
                    for j in range(len(event_parts))
                ]

                with self.subTest(
                    total=total,
                    frame_parts=frame_parts,
                    event_parts=event_parts,
                ):
                    self.assertEqual(
                        result["candidate_frames_overlapping_io_events"],
                        sum(count > 0 for count in frame_counts),
                    )
                    self.assertEqual(
                        result["candidate_frames_spanning_multiple_io_events"],
                        sum(count > 1 for count in frame_counts),
                    )
                    self.assertEqual(
                        result["io_events_overlapping_candidate_frames"],
                        sum(count > 0 for count in event_counts),
                    )
                    self.assertEqual(
                        result["io_events_overlapping_multiple_candidate_frames"],
                        sum(count > 1 for count in event_counts),
                    )
                    self.assertEqual(
                        result["io_events_without_complete_candidate_frame"],
                        sum(count == 0 for count in event_counts),
                    )
                    self.assertEqual(
                        result["candidate_frames_without_io_event"],
                        sum(count == 0 for count in frame_counts),
                    )
                    self.assertEqual(
                        result["frame_event_overlap_pair_count"],
                        sum(frame_counts),
                    )
                    self.assertFalse(result["packet_boundaries_verified"])


if __name__ == "__main__":
    unittest.main()
