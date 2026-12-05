"""Regression tests for strict JSON decoding in private fixture audits."""
import unittest

from tools.protocol_fixture_audit import FixtureAuditError, audit_fixture_bytes


APK_SHA256 = "a" * 64


class ProtocolFixtureAuditInvalidJsonTests(unittest.TestCase):
    def test_rejects_invalid_utf8_before_json_parsing(self):
        with self.assertRaisesRegex(FixtureAuditError, "valid UTF-8 JSON"):
            audit_fixture_bytes(
                b'{"schema_version":1,"invalid":"\xff"}',
                expected_apk_sha256=APK_SHA256,
            )

    def test_rejects_non_finite_json_constants(self):
        content = (
            b'{"schema_version":1,"apk_sha256":"' + APK_SHA256.encode("ascii")
            + b'","client_unchanged":true,'
            b'"capture_kind":"authorized_local_runtime",'
            b'"streams":{"server_to_client":["0000000178"],'
            b'"client_to_server":["01"]},"unexpected":NaN}'
        )
        with self.assertRaisesRegex(FixtureAuditError, "non-finite"):
            audit_fixture_bytes(content, expected_apk_sha256=APK_SHA256)


if __name__ == "__main__":
    unittest.main()
