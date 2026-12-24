"""Readiness gates require authorized local client evidence, not static facts alone."""
import threading
import unittest
from unittest.mock import patch

from server.protocol_evidence_registry import Evidence, EvidenceError
from server.protocol_evidence_gates import (
    STAGES,
    evaluate_evidence,
    evidence_record_digest,
)


def evidence(topic, verified=True, artifact_sha256="a" * 64,
             method="authorized_local_test", trace_sha256=None):
    return Evidence(
        topic, artifact_sha256, "offline fixture observation", method,
        verified,
        "tests/test_protocol_evidence_gates.py" if verified else None,
        (
            "python -m unittest discover -s tests -p test_protocol_evidence_gates.py -v"
            if verified else None
        ),
        trace_sha256=trace_sha256,
    )


def evaluate_approved(records, artifact_sha256=None):
    """Test helper explicitly approves these exact synthetic records."""
    # Identical records intentionally produce identical approval digests.
    # Keep the allowlist unique while leaving duplicate trace records visible
    # to the gate, which must count distinct trace fingerprints only.
    approved = tuple(dict.fromkeys(
        evidence_record_digest(record)
        for record in records
        if type(record) is Evidence and record.verified
    ))
    return evaluate_evidence(
        records,
        artifact_sha256=artifact_sha256,
        approved_evidence_digests=approved,
    )


class EvidenceGateTests(unittest.TestCase):
    def test_empty_registry_blocks_all_stages(self):
        result = evaluate_approved([])
        self.assertEqual(len(result), len(STAGES))
        self.assertTrue(all(not item.ready for item in result))
        self.assertEqual(result[0].missing, ("transport",))

    def test_unverified_records_do_not_unlock(self):
        result = evaluate_approved([evidence("transport", False)])
        self.assertFalse(result[0].ready)

    def test_verified_flag_without_reproduction_cannot_unlock(self):
        with self.assertRaises(EvidenceError):
            Evidence("transport", "a" * 64, "offline observation", "il2cpp_offline", True)

    def test_prerequisites_required(self):
        result = {item.stage: item for item in evaluate_approved(
            [evidence("login"), evidence("framing", trace_sha256="1" * 64),
             evidence("framing", trace_sha256="2" * 64)]
        )}
        self.assertFalse(result["login"].ready)
        self.assertEqual(result["login"].missing,
                         ("transport", "serialization", "handshake"))

    def test_verified_prefix_only(self):
        result = {item.stage: item for item in evaluate_approved(
            [evidence("transport"),
             evidence("framing", trace_sha256="1" * 64),
             evidence("framing", trace_sha256="2" * 64)]
        )}
        self.assertTrue(result["transport"].ready)
        self.assertTrue(result["framing"].ready)
        self.assertFalse(result["serialization"].ready)
        self.assertFalse(result["handshake"].ready)

    def test_handshake_requires_verified_serialization_stage(self):
        topics = ("transport", "framing", "handshake")
        result = {item.stage: item for item in evaluate_approved(
            [evidence(topic) for topic in topics if topic != "framing"]
            + [evidence("framing", trace_sha256="1" * 64),
               evidence("framing", trace_sha256="2" * 64)]
        )}
        self.assertFalse(result["serialization"].ready)
        self.assertFalse(result["handshake"].ready)
        self.assertEqual(result["handshake"].missing, ("serialization",))

    def test_all_stages_need_individual_evidence(self):
        records = [evidence(topic) for topic in STAGES if topic != "framing"]
        records.extend((
            evidence("framing", trace_sha256="1" * 64),
            evidence("framing", trace_sha256="2" * 64),
        ))
        result = evaluate_approved(records)
        self.assertTrue(all(item.ready for item in result))

    def test_player_and_map_are_required_before_movement(self):
        prefix = ("transport", "serialization", "handshake", "login",
                  "session", "movement")
        records = [evidence(topic) for topic in prefix]
        records.extend((
            evidence("framing", trace_sha256="1" * 64),
            evidence("framing", trace_sha256="2" * 64),
        ))
        result = {item.stage: item for item in evaluate_approved(records)}
        self.assertFalse(result["player"].ready)
        self.assertFalse(result["map"].ready)
        self.assertFalse(result["movement"].ready)
        self.assertEqual(result["movement"].missing, ("player", "map"))

    def test_invalid_collection_fails_closed(self):
        for invalid in (None, {}, [object()], [evidence("transport", False), None]):
            with self.subTest(invalid=repr(invalid)):
                with self.assertRaises(EvidenceError):
                    evaluate_evidence(invalid)

    def test_rejects_oversized_evidence_record_collection_before_scanning(self):
        records = [object()] * 4097
        with self.assertRaisesRegex(EvidenceError, "at most 4096"):
            evaluate_evidence(records)

    def test_rejects_oversized_approval_allowlist_before_digest_validation(self):
        oversized_unique_digests = frozenset(
            f"not-a-digest-{index}" for index in range(4097)
        )
        for digests in (
            ["not-a-digest"] * 4097,
            ("not-a-digest",) * 4097,
            oversized_unique_digests,
        ):
            with self.subTest(collection=type(digests).__name__):
                with self.assertRaisesRegex(EvidenceError, "at most 4096"):
                    evaluate_evidence([], approved_evidence_digests=digests)

    def test_input_order_does_not_change_results(self):
        items = [evidence("handshake"), evidence("transport"),
                 evidence("framing", trace_sha256="1" * 64),
                 evidence("framing", trace_sha256="2" * 64),
                 evidence("serialization")]
        self.assertEqual(evaluate_approved(items),
                         evaluate_approved(list(reversed(items))))

    def test_mixed_artifacts_cannot_be_combined_implicitly(self):
        records = [
            evidence("transport", artifact_sha256="a" * 64),
            evidence("framing", artifact_sha256="a" * 64, trace_sha256="1" * 64),
            evidence("framing", artifact_sha256="a" * 64, trace_sha256="2" * 64),
            evidence("serialization", artifact_sha256="b" * 64),
            evidence("handshake", artifact_sha256="b" * 64),
            evidence("login", artifact_sha256="b" * 64),
        ]
        with self.assertRaisesRegex(EvidenceError, "multiple artifacts"):
            evaluate_approved(records)

    def test_explicit_artifact_selection_keeps_prerequisites_isolated(self):
        records = [
            evidence("transport", artifact_sha256="a" * 64),
            evidence("framing", artifact_sha256="a" * 64, trace_sha256="1" * 64),
            evidence("framing", artifact_sha256="a" * 64, trace_sha256="2" * 64),
            evidence("serialization", artifact_sha256="b" * 64),
            evidence("handshake", artifact_sha256="b" * 64),
            evidence("login", artifact_sha256="b" * 64),
        ]
        selected_a = {item.stage: item for item in evaluate_approved(
            records, artifact_sha256="a" * 64
        )}
        self.assertTrue(selected_a["transport"].ready)
        self.assertTrue(selected_a["framing"].ready)
        self.assertFalse(selected_a["serialization"].ready)
        self.assertFalse(selected_a["login"].ready)

        selected_b = {item.stage: item for item in evaluate_approved(
            records, artifact_sha256="b" * 64
        )}
        self.assertFalse(selected_b["transport"].ready)
        self.assertFalse(selected_b["framing"].ready)
        self.assertFalse(selected_b["serialization"].ready)
        self.assertFalse(selected_b["login"].ready)

    def test_explicit_artifact_selector_is_validated(self):
        records = [evidence("transport")]
        for digest in ("BAD", "A" * 64):
            with self.subTest(digest=digest), self.assertRaises(EvidenceError):
                evaluate_approved(records, artifact_sha256=digest)
        with self.assertRaisesRegex(EvidenceError, "no evidence records"):
            evaluate_approved(records, artifact_sha256="b" * 64)

    def test_static_offline_methods_never_unlock_protocol_stages(self):
        for method in ("apk_zip_inventory", "jadx_offline", "il2cpp_offline"):
            with self.subTest(method=method):
                records = [evidence(topic, method=method) for topic in STAGES]
                result = evaluate_approved(records)
                self.assertTrue(all(not item.ready for item in result))
                self.assertEqual(result[-1].missing, STAGES)

    def test_rejects_list_subclass_before_iteration(self):
        class HostileList(list):
            def __iter__(self):
                raise AssertionError("custom collection iterator must not run")

        with self.assertRaisesRegex(EvidenceError, "built-in list or tuple"):
            evaluate_evidence(HostileList())

    def test_rejects_evidence_subclass_before_field_access(self):
        class HostileEvidence(Evidence):
            def __post_init__(self):
                # Deliberately bypass base validation to exercise the gate.
                pass

            def __getattribute__(self, name):
                if name in {"topic", "artifact_sha256", "verified"}:
                    raise AssertionError("custom evidence accessor must not run")
                return super().__getattribute__(name)

        record = HostileEvidence(
            "transport", "a" * 64, "offline observation", "il2cpp_offline"
        )
        with self.assertRaisesRegex(EvidenceError, "exact Evidence"):
            evaluate_evidence([record])

    def test_artifact_selector_rejects_string_subclass(self):
        class Digest(str):
            pass

        with self.assertRaisesRegex(EvidenceError, "lowercase SHA-256"):
            evaluate_approved(
                [evidence("transport")], artifact_sha256=Digest("a" * 64)
            )


    def test_record_collection_is_snapshotted_before_topic_aggregation(self):
        records = [evidence(topic) for topic in STAGES[:5] if topic != "framing"]
        records.extend((
            evidence("framing", trace_sha256="1" * 64),
            evidence("framing", trace_sha256="2" * 64),
        ))
        approved = tuple(evidence_record_digest(record) for record in records)
        original_digest = evidence_record_digest
        calls = 0

        def digest_and_mutate_records(record):
            nonlocal calls
            calls += 1
            if calls == 1:
                # Simulate another caller changing its list after fingerprint
                # selection but while the gate is aggregating approved records.
                records.clear()
            return original_digest(record)

        with patch(
            "server.protocol_evidence_gates.evidence_record_digest",
            side_effect=digest_and_mutate_records,
        ):
            result = evaluate_evidence(
                records,
                approved_evidence_digests=approved,
            )

        self.assertEqual(records, [])
        by_stage = {item.stage: item for item in result}
        self.assertTrue(by_stage["transport"].ready)
        self.assertTrue(by_stage["framing"].ready)
        self.assertTrue(by_stage["serialization"].ready)
        self.assertTrue(by_stage["handshake"].ready)
        self.assertTrue(by_stage["login"].ready)
        self.assertFalse(by_stage["session"].ready)

    def test_single_framing_trace_does_not_unlock_framing(self):
        records = [evidence("transport"),
                   evidence("framing", trace_sha256="1" * 64)]
        result = {item.stage: item for item in evaluate_approved(records)}
        self.assertTrue(result["transport"].ready)
        self.assertFalse(result["framing"].ready)
        self.assertEqual(result["framing"].missing, ("framing",))

    def test_repeated_same_trace_digest_does_not_count_twice(self):
        records = [evidence("transport"),
                   evidence("framing", trace_sha256="1" * 64),
                   evidence("framing", trace_sha256="1" * 64)]
        result = {item.stage: item for item in evaluate_approved(records)}
        self.assertFalse(result["framing"].ready)

    def test_trace_digest_is_validated_and_bound_into_record_digest(self):
        with self.assertRaisesRegex(EvidenceError, "trace_sha256"):
            evidence("framing", trace_sha256="BAD")
        first = evidence("framing", trace_sha256="1" * 64)
        second = evidence("framing", trace_sha256="2" * 64)
        self.assertNotEqual(evidence_record_digest(first), evidence_record_digest(second))

    def test_static_analysis_cannot_unlock_framing_even_with_two_trace_hashes(self):
        for method in ("apk_zip_inventory", "jadx_offline", "il2cpp_offline"):
            with self.subTest(method=method):
                records = [
                    evidence("transport", method=method),
                    evidence("framing", method=method, trace_sha256="1" * 64),
                    evidence("framing", method=method, trace_sha256="2" * 64),
                ]
                result = {item.stage: item for item in evaluate_approved(records)}
                self.assertFalse(result["transport"].ready)
                self.assertFalse(result["framing"].ready)
                self.assertEqual(result["framing"].missing, ("transport", "framing"))

    def test_default_gate_requires_explicit_digest_approval(self):
        record = evidence("transport")
        self.assertFalse(evaluate_evidence([record])[0].ready)

        approved = (evidence_record_digest(record),)
        result = evaluate_evidence(
            [record], approved_evidence_digests=approved
        )
        self.assertTrue(result[0].ready)

        changed = Evidence(
            "transport",
            "a" * 64,
            "different observation",
            "authorized_local_test",
            True,
            "tests/test_protocol_evidence_gates.py",
            "python -m unittest discover -s tests -p test_protocol_evidence_gates.py -v",
        )
        self.assertFalse(
            evaluate_evidence(
                [changed], approved_evidence_digests=approved
            )[0].ready
        )

    def test_approved_digest_values_are_validated(self):
        record = evidence("transport")
        for invalid in ("A" * 64, "not-a-digest", True):
            with self.subTest(invalid=repr(invalid)), self.assertRaises(EvidenceError):
                evaluate_evidence(
                    [record], approved_evidence_digests=(invalid,)
                )
        digest = evidence_record_digest(record)
        with self.assertRaisesRegex(EvidenceError, "duplicate"):
            evaluate_evidence(
                [record], approved_evidence_digests=(digest, digest)
            )

    def test_rejects_frozen_record_mutated_before_gate_evaluation(self):
        record = evidence("transport")
        object.__setattr__(record, "verified", 1)

        with self.assertRaisesRegex(EvidenceError, "valid exact Evidence"):
            evaluate_evidence([record])

    def test_rejects_frozen_record_with_deleted_field_at_gate_and_digest_boundaries(self):
        record = evidence("transport")
        object.__delattr__(record, "observation")

        with self.assertRaisesRegex(EvidenceError, "invalid record"):
            evidence_record_digest(record)
        with self.assertRaisesRegex(EvidenceError, "valid exact Evidence"):
            evaluate_evidence([record])

    def test_gate_uses_validated_record_copies_during_concurrent_mutation(self):
        records = [
            evidence(
                topic,
                trace_sha256=("1" * 64 if topic == "framing" else None),
            )
            for topic in STAGES[:4]
        ]
        # Framing needs two distinct trace fingerprints before the handshake
        # assertion below can legitimately be ready.
        records.append(evidence("framing", trace_sha256="2" * 64))
        mutable_candidate = Evidence(
            "transport",
            "a" * 64,
            "second transport observation",
            "authorized_local_test",
            True,
            "tests/test_protocol_evidence_gates.py",
            "python -m unittest discover -s tests -p test_protocol_evidence_gates.py -v",
        )
        records.append(mutable_candidate)
        approved = tuple(evidence_record_digest(record) for record in records)
        original_digest = evidence_record_digest
        digest_ready = threading.Event()
        resume_evaluation = threading.Event()
        digest_calls = 0
        results = []
        errors = []

        def pause_after_final_digest(record):
            nonlocal digest_calls
            digest_calls += 1
            digest = original_digest(record)
            if digest_calls == len(records):
                digest_ready.set()
                if not resume_evaluation.wait(timeout=2):
                    raise AssertionError("gate evaluation was not released")
            return digest

        def evaluate():
            try:
                with patch(
                    "server.protocol_evidence_gates.evidence_record_digest",
                    side_effect=pause_after_final_digest,
                ):
                    results.append(evaluate_evidence(
                        records,
                        approved_evidence_digests=approved,
                    ))
            except BaseException as exc:
                errors.append(exc)

        worker = threading.Thread(target=evaluate)
        worker.start()
        try:
            self.assertTrue(digest_ready.wait(timeout=2))
            # The digest was already computed for a second transport record.
            # Mutating its caller-owned object must not relabel it as login.
            object.__setattr__(mutable_candidate, "topic", "login")
        finally:
            resume_evaluation.set()
            worker.join(timeout=2)

        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 1)
        by_stage = {item.stage: item for item in results[0]}
        self.assertTrue(by_stage["handshake"].ready)
        self.assertFalse(by_stage["login"].ready)
        self.assertEqual(by_stage["login"].missing, ("login",))


    def test_repeated_framing_observation_of_same_trace_does_not_unlock(self):
        records = [
            evidence("transport"),
            evidence("framing", trace_sha256="1" * 64),
            evidence("framing", trace_sha256="1" * 64),
        ]
        result = {item.stage: item for item in evaluate_approved(records)}
        self.assertTrue(result["transport"].ready)
        self.assertFalse(result["framing"].ready)
        self.assertEqual(result["framing"].missing, ("framing",))

    def test_framing_records_without_private_trace_fingerprints_do_not_unlock(self):
        first = evidence("framing", trace_sha256=None)
        second = Evidence(
            first.topic, first.artifact_sha256, "second independently described observation",
            first.method, first.verified, first.test_reference, first.reproduction,
            trace_sha256=None,
        )
        result = {item.stage: item for item in evaluate_approved([
            evidence("transport"), first, second
        ])}
        self.assertTrue(result["transport"].ready)
        self.assertFalse(result["framing"].ready)
        self.assertEqual(result["framing"].missing, ("framing",))


    def test_two_distinct_framing_traces_need_both_explicit_approvals(self):
        transport = evidence("transport")
        first = evidence("framing", trace_sha256="1" * 64)
        second = evidence("framing", trace_sha256="2" * 64)

        # A distinct trace fingerprint is not enough: its exact Evidence
        # record must also be present in the operator-reviewed allowlist.
        approved = (
            evidence_record_digest(transport),
            evidence_record_digest(first),
        )
        result = {item.stage: item for item in evaluate_evidence(
            [transport, first, second],
            approved_evidence_digests=approved,
        )}
        self.assertTrue(result["transport"].ready)
        self.assertFalse(result["framing"].ready)
        self.assertEqual(result["framing"].missing, ("framing",))


if __name__ == "__main__":
    unittest.main()
