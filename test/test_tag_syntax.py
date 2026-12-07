"""Regression tests for shared Plum-Antibodies tag syntax validation."""

import unittest

from app.utils.tagrules import (
    normalize_tag_rule_fields,
    normalize_tags,
    parse_tag_rule_yaml,
    parse_tags_text,
)
from plum_antibodies import TagValidationError, validate_tag


class TagSyntaxTests(unittest.TestCase):
    """Ensure UI/import code delegates tag syntax to Plum-Antibodies."""

    def test_normalization_uses_the_shared_library(self):
        """Normalize valid and legacy tag values through the shared API."""
        self.assertEqual(
            normalize_tags(["TAG:Vendor:Cisco", "cpe:cisco:ios"]),
            ["vendor:cisco", "cpe:cisco:ios"],
        )

    def test_invalid_tag_cannot_be_prepared_for_insertion(self):
        """Reject malformed UI/import tag values before persistence."""
        with self.assertRaises(TagValidationError):
            parse_tags_text("product:bad tag")

    def test_empty_document_tag_sets_remain_valid(self):
        """Allow scan documents to have no computed tags."""
        self.assertEqual(normalize_tags([]), [])

    def test_web_server_name_limit_at_rule_write_boundaries(self):
        """Validate new rule input while historical tags and rule removal stay readable."""
        for size in (25, 26):
            product = "product:" + "x" * size
            tags = ["type:webserver", product]
            document = (
                "name: example\nuuid: 9fc4762c-406d-4765-9c72-1353ae8579ae\n"
                f"description: Example\nquery: port:80\ntags: [{', '.join(tags)}]\n"
            )
            if size == 25:
                self.assertEqual(parse_tag_rule_yaml(document)["tags"], tags)
                self.assertEqual(
                    normalize_tag_rule_fields("Example", "port:80", tags)["tags"], tags
                )
            else:
                with self.assertRaisesRegex(TagValidationError, "at most 25"):
                    normalize_tag_rule_fields("Example", "port:80", tags)
                with self.assertRaisesRegex(TagValidationError, "at most 25"):
                    parse_tag_rule_yaml(document)
                self.assertEqual(
                    parse_tag_rule_yaml(document, validate_operands=False)["tags"], tags
                )
                self.assertEqual(normalize_tags(tags), tags)

    def test_matching_rules_can_share_a_tag(self):
        """Collapse duplicate tags contributed by different matched rules."""
        self.assertEqual(normalize_tags(["proto:ssh", "PROTO:SSH"]), ["proto:ssh"])

    def test_yaml_import_and_editor_reject_padding_in_rule_operands(self):
        """Reject ignored whitespace before saving, including in grouped predicates."""
        for query in (
            'port:443 AND (banner:x OR http_title:" Login - CyberPanel ")',
            'http_headval:server.bg:" Apache"',
            'nse.body:rdp.lk:"target: demo\t"',
        ):
            with self.subTest(query=query):
                document = (
                    "name: example\nuuid: 9fc4762c-406d-4765-9c72-1353ae8579ae\n"
                    f"description: Example\nquery: '{query}'\ntags: [type:service]\n"
                )
                with self.assertRaisesRegex(
                    ValueError, "leading or trailing whitespace"
                ):
                    normalize_tag_rule_fields("Example", query, ["type:service"])
                with self.assertRaisesRegex(
                    ValueError, "leading or trailing whitespace"
                ):
                    parse_tag_rule_yaml(document)
                self.assertEqual(
                    parse_tag_rule_yaml(document, validate_operands=False)["uuid"],
                    "9fc4762c-406d-4765-9c72-1353ae8579ae",
                )
        clean = 'http_title:"login - cyberpanel" OR nse.body.lk:"target:  demo"'
        self.assertEqual(
            normalize_tag_rule_fields("Example", clean, ["type:service"])["query"],
            clean,
        )

    def test_library_reports_the_same_invalid_syntax(self):
        """Expose the canonical validation behavior to consumers."""
        with self.assertRaises(TagValidationError):
            validate_tag("product")

    def test_yaml_rule_requires_name_and_uses_it_as_metadata(self):
        """Require a YAML name without imposing name uniqueness or filename rules."""
        document = (
            "uuid: 9fc4762c-406d-4765-9c72-1353ae8579ae\n"
            "name: Shared display name\n"
            "description: Example\n"
            "query: banner:Example\n"
            "tags:\n- type:service\n"
        )
        self.assertEqual(parse_tag_rule_yaml(document)["name"], "Shared display name")
        with self.assertRaisesRegex(ValueError, "name"):
            parse_tag_rule_yaml(document.replace("name: Shared display name\n", ""))
