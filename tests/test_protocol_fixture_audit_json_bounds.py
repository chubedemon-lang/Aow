"""Resource-bound regression tests for private fixture JSON parsing."""
import unittest

from tools.protocol_fixture_audit import FixtureAuditError, audit_fixture_bytes


APK_SHA256 = "a" * 64


class ProtocolFixtureAuditJsonBoundsTests(unittest.TestCase):
    def test_rejects_excessive_json_nesting_before_object_construction(self):
        content = b"[" * 65 + b"0" + b"]" * 65
        with self.assertRaisesRegex(FixtureAuditError, "nesting"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)

    def test_rejects_excessive_json_token_count(self):
        content = b"[" + (b"0," * 50_000) + b"0]"
        with self.assertRaisesRegex(FixtureAuditError, "token count"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)


if __name__ == "__main__":
    unittest.main()
