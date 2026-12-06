"""Resource-bound regression tests for private fixture JSON parsing."""
import json
import unittest

from tools.protocol_fixture_audit import (
    MAX_JSON_NESTING,
    FixtureAuditError,
    _validate_json_nesting,
    audit_fixture_bytes,
)


APK_SHA256 = "a" * 64


class ProtocolFixtureAuditJsonBoundsTests(unittest.TestCase):
    def test_rejects_excessive_json_nesting_before_object_construction(self):
        # Keep the document root a valid fixture object; place the over-deep
        # value in an otherwise unsupported field so the pre-parser guard wins.
        prefix = (
            b'{"schema_version":1,"apk_sha256":"' + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["00000001"],'
            b'"client_to_server":["00"]},"extra":'
        )
        content = prefix + b"[" * 65 + b"0" + b"]" * 65 + b"}"
        with self.assertRaisesRegex(FixtureAuditError, "nesting"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)

    def test_rejects_excessive_json_token_count_before_object_construction(self):
        # Use a structurally valid fixture envelope with an oversized extra
        # array. Token counting must reject it before schema validation/loads.
        prefix = (
            b'{"schema_version":1,"apk_sha256":"' + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["00000001"],'
            b'"client_to_server":["00"]},"extra":['
        )
        content = prefix + (b"0," * 100_000) + b"0]}"
        with self.assertRaisesRegex(FixtureAuditError, "token count"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)

    def test_accepts_exact_nesting_limit(self):
        document = "[" * MAX_JSON_NESTING + "0" + "]" * MAX_JSON_NESTING
        _validate_json_nesting(document)

    def test_rejects_one_level_over_nesting_limit(self):
        depth = MAX_JSON_NESTING + 1
        document = "[" * depth + "0" + "]" * depth
        with self.assertRaisesRegex(FixtureAuditError, "nesting"):
            _validate_json_nesting(document)


    def test_rejects_duplicate_json_object_keys(self):
        # Duplicate keys are ambiguous across JSON implementations. The
        # fixture parser must reject them rather than silently keeping one.
        content = (
            b'{"schema_version":1,"schema_version":1,"apk_sha256":"'
            + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["00000001"],'
            b'"client_to_server":["00"]}}'
        )
        with self.assertRaisesRegex(FixtureAuditError, "duplicate JSON object key"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)

    def test_escaped_structural_characters_inside_strings_do_not_change_depth(self):
        document = r'{"value":"\" [ { ] } \\ text"}'
        json.loads(document)
        _validate_json_nesting(document)


if __name__ == "__main__":
    unittest.main()
