"""Regression tests for the bounded JSON pre-scan used by private fixture audit."""
import unittest
from unittest.mock import patch

from tools.protocol_fixture_audit import FixtureAuditError, _validate_json_nesting


class JsonStringControlCharacterTests(unittest.TestCase):
    def test_rejects_unescaped_line_feed_inside_string(self):
        document = '{"value":"first\nsecond"}'
        with patch(
            "tools.protocol_fixture_audit.json.loads",
            side_effect=AssertionError("object construction must not run"),
        ):
            with self.assertRaisesRegex(FixtureAuditError, "valid UTF-8 JSON"):
                _validate_json_nesting(document)

    def test_rejects_unescaped_tab_inside_string(self):
        document = '{"value":"first\tsecond"}'
        with self.assertRaises(FixtureAuditError):
            _validate_json_nesting(document)

    def test_accepts_escaped_control_character(self):
        _validate_json_nesting('{"value":"first\\nsecond"}')


if __name__ == "__main__":
    unittest.main()
