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

    def test_rejects_every_unescaped_json_control_character(self):
        for codepoint in range(0x20):
            document = '{"value":"left' + chr(codepoint) + 'right"}'
            with self.subTest(codepoint=codepoint):
                with self.assertRaises(FixtureAuditError):
                    _validate_json_nesting(document)

    def test_accepts_all_json_escaped_control_characters(self):
        escaped = "".join("\\u%04x" % codepoint for codepoint in range(0x20))
        _validate_json_nesting('{"value":"' + escaped + '"}')

    def test_accepts_escaped_newline(self):
        _validate_json_nesting('{"value":"first\\nsecond"}')


if __name__ == "__main__":
    unittest.main()
