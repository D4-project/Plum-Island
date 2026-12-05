"""Keep header name scoping separate from value matching in tag rules."""
import unittest
from app.utils.tagrules import document_matches_criteria_groups


class HeaderRuleMatchingTest(unittest.TestCase):
    """Exercise real parsed-document header values without external services."""

    def test_header_value_modifiers(self):
        """Match only the named header, including URLs containing colons."""
        doc = {'http_headval': ['link:<https://example.org/wp-json/>; rel="https://api.w.org/"',
                                'x-pingback:https://example.org/xmlrpc.php']}
        cases = [
            ('http_headval.lk', 'link:https://api.w.org/', True),
            ('http_headval.lk', 'x-pingback:/xmlrpc.php', True),
            ('http_headval.lk', 'server:/wp-json/', False),
            ('http_headval.bg', 'link:<https://example.org/', True),
            ('http_headval.bg', 'link:/wp-json/', False),
            ('http_headval', 'x-pingback:https://example.org/xmlrpc.php', True),
            ('http_headval', 'x-pingback:/xmlrpc.php', False),
        ]
        for field, value, expected in cases:
            with self.subTest(field=field, value=value):
                self.assertEqual(document_matches_criteria_groups(doc, [{field: [value]}]), expected)
