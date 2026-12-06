"""Regression tests for duplicate keys in nested private fixture JSON objects."""
import unittest

from tools.protocol_fixture_audit import FixtureAuditError, audit_fixture_bytes


APK_SHA256 = "a" * 64


class ProtocolFixtureAuditNestedDuplicateKeysTests(unittest.TestCase):
    def test_rejects_duplicate_stream_direction_key(self):
        content = (
            b'{"schema_version":1,"apk_sha256":"' + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["0000000178"],'
            b'"server_to_client":["0000000179"],'
            b'"client_to_server":["01"]}}'
        )
        with self.assertRaisesRegex(FixtureAuditError, "duplicate JSON object key"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)

    def test_rejects_duplicate_key_in_nested_extension_object(self):
        # Duplicate detection must apply recursively, not only to the root
        # fixture envelope. The unknown extension is still parsed before
        # schema validation rejects unknown root fields.
        content = (
            b'{"schema_version":1,"apk_sha256":"' + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["0000000178"],'
            b'"client_to_server":["01"]},'
            b'"extra":{"source":"first","source":"second"}}'
        )
        with self.assertRaisesRegex(FixtureAuditError, "duplicate JSON object key"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)


if __name__ == "__main__":
    unittest.main()
