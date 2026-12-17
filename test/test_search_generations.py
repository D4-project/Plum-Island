"""Synthetic search regressions through the real generation reader, without services."""

from contextlib import ExitStack
from typing import NamedTuple
from unittest import TestCase

from test.test_kvrocks_search import (
    GenerationClient,
    generation_prefix,
    isolated_search_view,
    make_indexer,
)
from kvrocks_document_index import DOCUMENT_FIELDS
from search_debug import SearchDiagnostics

# Exercise the private view boundary with an explicitly pinned test generation.
# pylint: disable=protected-access

TITLE_OR_CERT = (
    'http_title.lk:"Trellix" OR x509_subject.lk:"Trellix" OR x509_issuer.lk:"Trellix"'
)


CATALOGUES = ("http_title", "x509_subject", "x509_issuer", "http_headval:server")


class Budget(NamedTuple):
    """Maximum commands, pipeline executions and logical SCAN passes."""

    commands: int
    pipelines: int
    scans: int


class GenerationSearchTest(TestCase):
    """Only the physical store is fake. Keep SCAN, key ownership and planning real."""

    def setUp(self):
        self.indexer = make_indexer()
        self.store = self.indexer.r
        self.indexer.r = GenerationClient(self.store, "active")
        self.indexer.r._chain = ["active", "parent"]
        self.view = isolated_search_view(self.indexer)

    def posting(self, key, *uids, generation="active"):
        """An owned key with no value hides its ancestor's posting."""
        self.store.sets.setdefault(GenerationClient.owned(generation), set()).add(key)
        if uids:
            self.store.sets[generation_prefix(generation) + key] = set(uids)

    def match(self, query, scope):
        """Use the same parser and UID planner as the search page."""
        criteria, valid, error = self.view.parse_query(query)
        self.assertTrue(valid, error)
        return self.view._get_matching_uids(self.indexer, criteria, scope)

    def check_scopes(self, query, expected):
        """Pin the answer independently of any matching helper or scan strategy."""
        for scope in (None, set(), {"prefix", "inside", "stale", "deleted", "none"}):
            with self.subTest(query=query, scope=scope):
                wanted = expected if scope is None else expected & scope
                self.assertEqual(self.match(query, scope), wanted)

    def test_generic_fields_and_modifier_aliases(self):
        """A substring in a different value or a shadowed posting must not leak."""
        # Dedicated tests exercise IP/CIDR, PTR history and exact-only fields.
        special = {"ip", "net", "ptr", "lastptr", "tag", "engine", "nodata"}
        fields = set(DOCUMENT_FIELDS) - special - {"port_protocol", "http_headval"}
        self.assertEqual(set(self.view.search_keywords()), fields | special)
        for field in sorted(fields | {"http_headval:server"}):
            self.store.sets.clear()
            self.posting("http_headval:x-other:42", "none")
            self.posting(f"{field}:42", "stale", generation="parent")
            self.posting(f"{field}:42", "exact")
            self.posting(f"{field}:420", "prefix", generation="parent")
            self.posting(f"{field}:142", "inside")
            self.posting(f"{field}:421", "deleted", generation="parent")
            self.posting(f"{field}:421")
            self.posting(f"{field}:99", "none")
            self.check_scopes(f"{field}:42", {"exact"})
            for suffix in ("bg", "begin"):
                self.check_scopes(f"{field}.{suffix}:42", {"exact", "prefix"})
            for suffix in ("lk", "like"):
                self.check_scopes(f"{field}.{suffix}:42", {"exact", "prefix", "inside"})
            if field != "http_headval:server":
                # Legacy suffixes do not mean unary NOT in the search index.
                for suffix in ("nt", "not"):
                    self.check_scopes(f"{field}.{suffix}:42", set())

    def test_addresses_and_exact_only_fields(self):
        """Keep implicit Nmap membership and the special field restrictions."""
        self.posting("all_uids", "exact", "inside", "none")
        self.posting("engine:masscan", "inside", generation="parent")
        self.posting("ip:192.0.2.1", "exact")
        self.posting("ip:192.0.2.10", "inside", generation="parent")
        self.posting("net:192.0.2.0/24", "exact", "inside", generation="parent")
        self.posting("tag:product:example", "exact", "inside")
        self.posting("nodata:true", "none")
        self.posting("nodata:80", "none")
        for field, value in (
            ("tag", "product:example"),
            ("engine", "nmap"),
            ("nodata", "80"),
        ):
            for suffix in ("lk", "like", "bg", "begin", "nt", "not"):
                query = f"{field}.{suffix}:{value}"
                self.assertFalse(self.view.parse_query(query)[1], query)
        for query, expected in {
            "ip:192.0.2.1": {"exact"},
            "net:192.0.2.0/24": {"exact", "inside"},
            "tag:product:example": {"exact", "inside"},
            "engine:masscan": {"inside"},
            "nodata": {"none"},
            "nodata:80": {"none"},
        }.items():
            self.check_scopes(query, expected)
        self.assertEqual(self.match("engine:nmap", None), {"exact", "none"})
        self.assertEqual(self.match("engine:nmap", {"exact", "inside"}), {"exact"})
        for suffix in ("lk", "like", "bg", "begin"):
            self.check_scopes(f"ip.{suffix}:192.0.2.1", {"exact", "inside"})
            self.check_scopes(f"net.{suffix}:192.0.2.", {"exact", "inside"})

    def test_disjunction_and_exclusions_preserve_visibility(self):
        """A UID may match two branches. Replaced and deleted keys stay hidden."""
        self.posting("http_title:trellix console", "stale", generation="parent")
        self.posting("http_title:trellix console", "exact", "inside")
        self.posting("x509_subject:cn=trellix", "prefix", "inside", generation="parent")
        self.posting("x509_issuer:o=trellix", "issuer")
        self.posting("x509_issuer:o=trellix old", "deleted", generation="parent")
        self.posting("x509_issuer:o=trellix old")
        self.posting("port:443", "inside", "issuer", "deleted", "stale")
        self.check_scopes(TITLE_OR_CERT, {"exact", "prefix", "inside", "issuer"})
        self.check_scopes(f"({TITLE_OR_CERT}) AND port:443", {"inside", "issuer"})
        self.check_scopes(f"({TITLE_OR_CERT}) AND NOT port:443", {"exact", "prefix"})
        self.check_scopes('x509_subject.lk:"missing"', set())

    def test_exact_ipv6_address(self):
        """Match a compressed IPv6 address exactly, including inherited UIDs."""
        self.posting("ip:2001:db8::1", "web", "mail", generation="parent")
        self.posting("ip:2001:db8::10", "neighbor")
        self.posting("ip:192.0.2.1", "ipv4")
        query = "ip:2001:db8::1"
        self.assertEqual(self.match(query, None), {"web", "mail"})
        self.assertEqual(self.match(query, {"mail", "neighbor", "ipv4"}), {"mail"})

    def test_ipv6_address_and_port(self):
        """Intersect the active IPv6 address with port evidence from its parent."""
        self.posting("ip:2001:db8::1", "old", generation="parent")
        self.posting("ip:2001:db8::1", "web", "mail")
        self.posting("ip:2001:db8::10", "neighbor")
        self.posting("ip:192.0.2.1", "ipv4")
        self.posting("port:443", "old", "web", "neighbor", "ipv4", generation="parent")
        self.posting("port:25", "mail")
        query = "ip:2001:db8::1 AND port:443"
        self.assertEqual(self.match(query, None), {"web"})
        self.assertEqual(self.match(query, {"web", "mail", "ipv4"}), {"web"})
        self.assertEqual(self.match(query, {"old", "mail", "neighbor"}), set())

    def check_cost(self, query, scope, expected, budget):
        """Count physical calls, including ownership checks behind logical reads."""
        with self.subTest(
            query=query, candidates=len(scope) if scope is not None else None
        ):
            with ExitStack() as cleanup:
                stats = SearchDiagnostics(cleanup)
                stats.instrument(self.indexer.r)
                self.assertEqual(self.match(query, scope), expected)
            calls = stats.kvrocks["commands"]
            total = sum(
                row["direct_calls"] + row["pipeline_calls"] for row in calls.values()
            )
            self.assertLessEqual(total, budget.commands)
            self.assertLessEqual(stats.kvrocks["pipeline_executions"], budget.pipelines)
            self.assertLessEqual(
                calls.get("SCAN", {}).get("direct_calls", 0), budget.scans
            )

    def test_small_scope_boundary(self):
        """A covered set of 128 UIDs must avoid the catalogue, including misses."""
        scope = {str(i) for i in range(128)}
        for uid in scope:
            self.posting(f"coverage:{uid}")
            self.store.strings[generation_prefix("active") + f"coverage:{uid}"] = "v1"
        for field in ("http_title", "http_server", "banner", "fqdn_requested"):
            self.posting(f"{field}s:0", "needle.example")
            self.posting(f"{field}:needle.example", "0")
            budget = Budget(commands=264, pipelines=10, scans=0)
            self.check_cost(f"{field}.lk:needle", scope, {"0"}, budget)
            self.check_cost(f"{field}.lk:absent", scope, set(), budget)

    def test_catalogue_command_budgets(self):
        """Bound current costs on 1,000 values per field, split over two generations."""
        for field in CATALOGUES:
            for i in range(1000):
                value = "trellix" if i == 0 else f"other-{i}"
                self.posting(
                    f"{field}:{value}",
                    str(i),
                    generation="parent" if i % 2 else "active",
                )
        scope = {str(i) for i in range(129)}
        self.check_cost(TITLE_OR_CERT, set(), set(), Budget(0, 0, 0))
        self.check_cost("http_title:trellix", scope, {"0"}, Budget(4, 4, 0))
        self.check_cost("http_title.bg:trell", scope, {"0"}, Budget(6, 4, 2))
        # Current fallback visits 500 active and 500 inherited keys per field,
        # i.e. 1,500 ownership probes. Tighten these ceilings after prefiltering.
        for field in CATALOGUES:
            self.check_cost(f"{field}.lk:trellix", scope, {"0"}, Budget(1504, 1502, 2))
        self.check_cost(TITLE_OR_CERT, scope, {"0"}, Budget(4512, 4506, 6))
        self.check_cost("x509_subject.lk:absent", {"0"}, set(), Budget(1502, 1500, 2))
        self.check_cost(
            "http_title.bg:other-", scope, scope - {"0"}, Budget(4000, 3998, 2)
        )
        # Without a date scope the export planner also reads every posting to
        # seed the search. Guard that path independently of the page budget.
        self.check_cost("x509_subject.lk:trellix", None, {"0"}, Budget(5506, 5502, 4))
