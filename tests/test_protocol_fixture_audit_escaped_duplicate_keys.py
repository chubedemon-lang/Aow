"""Regression tests for JSON keys with equivalent escaped spellings."""
import unittest

from tools.protocol_fixture_audit import FixtureAuditError, audit_fixture_bytes


APK_SHA256 = "a" * 64


class ProtocolFixtureAuditEscapedDuplicateKeysTests(unittest.TestCase):
    def test_rejects_escaped_equivalent_root_key(self):
        content = (
            b'{"schema_version":1,"\\u0073chema_version":1,"apk_sha256":"'
            + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["00000001"],'
            b'"client_to_server":["00"]}}'
        )
        with self.assertRaisesRegex(FixtureAuditError, "duplicate JSON object key"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)

    def test_rejects_escaped_equivalent_nested_key(self):
        content = (
            b'{"schema_version":1,"apk_sha256":"' + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["00000001"],'
            b'"client_to_server":["00"]},'
            b'"extra":{"source":"first","sou\\u0072ce":"second"}}'
        )
        with self.assertRaisesRegex(FixtureAuditError, "duplicate JSON object key"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)


if __name__ == "__main__":
    unittest.main()
