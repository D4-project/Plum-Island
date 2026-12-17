"""CPE aliases preserve exact lookup and Boolean semantics without services."""

import unittest

from test import test_search_not


class CPESearchTest(unittest.TestCase):
    """Exercise production view parsing and search with the in-memory backend."""

    def setUp(self):
        """Seed distinct application, hardware and OS identities."""
        self.fixture = test_search_not.SearchNotTest()
        self.fixture.setUp()
        for part in "aho":
            self.fixture.add_doc(part, f"192.0.2.{ord(part)}", [f"cpe:/{part}:v:p"])
        self.fixture.add_doc("legacy", "192.0.2.1", ["cpe:a:v:p"])

    def test_aliases_select_only_canonical_memberships(self):
        """All parts, cases and quoting resolve to the canonical exact key."""
        for part in "aho":
            for value in (f"cpe:{part}:v:p", f"cpe:/{part}:v:p"):
                for query in (f"tag:{value}", f'TAG:"{value.upper()}"'):
                    with self.subTest(query=query):
                        result = self.fixture.view.execute_search(query, 200, 300)
                        self.assertEqual(self.fixture.uids(result), {part})

    def test_boolean_and_paged_search_use_the_same_alias(self):
        """NOT and grouped aliases work in full and paginated execution."""
        query = "(tag:cpe:a:v:p OR tag:cpe:h:v:p) NOT tag:cpe:a:v:p"
        for search in (
            self.fixture.view.execute_search,
            self.fixture.view.execute_search_page,
        ):
            self.assertEqual(self.fixture.uids(search(query, 200, 300)), {"h"})

    def test_other_fields_and_cpe_forms_are_not_rewritten(self):
        """Do not alter banner text, unrelated tags or already canonical CPEs."""
        for field, value in (
            ("banner", "cpe:a:v:p"),
            ("tag", "product:cpe:a:v:p"),
            ("tag", "cpe:2.3:a:v:p"),
            ("tag", "cpe:x:v:p"),
            ("tag", "cpe:/a:v:p"),
        ):
            criteria, valid, error = self.fixture.view.parse_query(f'{field}:"{value}"')
            self.assertTrue(valid, error)
            self.assertEqual(criteria, [{field: [value]}])
