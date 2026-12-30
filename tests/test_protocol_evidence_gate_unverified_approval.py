"""Regression tests for explicit approval of unverified protocol evidence.

An operator allowlist digest must never override the record's verified flag.
"""
import unittest

from server.protocol_evidence_gates import (
    evaluate_evidence,
    evidence_record_digest,
)
from server.protocol_evidence_registry import Evidence


def make_evidence(topic, *, verified, trace_sha256=None):
    return Evidence(
        topic,
        "a" * 64,
        "synthetic offline observation",
        "authorized_local_test",
        verified,
        "tests/test_protocol_evidence_gate_unverified_approval.py"
        if verified else None,
        "python -m unittest discover -s tests -p "
        "test_protocol_evidence_gate_unverified_approval.py -v"
        if verified else None,
        trace_sha256=trace_sha256,
    )


class ExplicitApprovalCannotOverrideVerificationTests(unittest.TestCase):
    def test_allowlisted_unverified_record_does_not_unlock_transport(self):
        record = make_evidence("transport", verified=False)
        result = evaluate_evidence(
            [record],
            approved_evidence_digests=(evidence_record_digest(record),),
        )

        self.assertFalse(result[0].ready)
        self.assertEqual(result[0].missing, ("transport",))

    def test_unverified_second_trace_does_not_unlock_framing(self):
        transport = make_evidence("transport", verified=True)
        first = make_evidence(
            "framing", verified=True, trace_sha256="1" * 64
        )
        second = make_evidence(
            "framing", verified=False, trace_sha256="2" * 64
        )
        approved = tuple(
            evidence_record_digest(record)
            for record in (transport, first, second)
        )

        result = {
            item.stage: item
            for item in evaluate_evidence(
                [transport, first, second],
                approved_evidence_digests=approved,
            )
        }

        self.assertTrue(result["transport"].ready)
        self.assertFalse(result["framing"].ready)
        self.assertEqual(result["framing"].missing, ("framing",))


if __name__ == "__main__":
    unittest.main()
