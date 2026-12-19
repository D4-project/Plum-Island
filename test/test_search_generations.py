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
from search_plan import CandidatePlanner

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

    def test_exact_intersection_probes_only_survivors(self):
        """Bound each SMISMEMBER and each pipeline, even for an inherited value."""
        selected = {str(i) for i in range(5001)}
        self.posting("tag:product:rare", *selected)
        broad = {str(i) for i in range(1, 6000)}
        self.posting("tag:proto:tls", *broad, generation="parent")
        query = "tag:proto:tls AND tag:product:rare"
        self.assertEqual(self.match(query, selected | {"outside"}), selected & broad)
        key = generation_prefix("parent") + "tag:proto:tls"
        probes = []
        for _, batch in self.store.batches:
            requests = [cmd for cmd in batch if cmd[1] == key and cmd[0] != "count"]
            self.assertLessEqual(len(requests), 10)
            for name, _, *uids in requests:
                self.assertEqual(name, "members")
                self.assertLessEqual(len(uids), 500)
                probes.extend(uids)
        self.assertCountEqual(probes, selected)

    def test_repeated_exact_across_branches_and_batches(self):
        """A narrow first branch cannot poison a repeated membership lookup."""
        self.posting("port:443", "a")
        self.posting("port:80", "b")
        self.posting("port:25", "c")
        self.posting("tag:proto:tls", "a", "b", "outside", "extra")
        query = "port:443 tag:proto:tls OR port:80 tag:proto:tls OR port:25"
        self.assertEqual(self.match(query, {"a", "b"}), {"a", "b"})
        planner = CandidatePlanner(self.indexer, self.view.parse_query(query)[0])
        self.assertEqual(planner.execute_batch(["a", "b"]), {"a", "b"})
        self.assertEqual(planner.execute_batch(["c"]), {"c"})

    def test_certificate_pairs_and_forward_fallback(self):
        """Incomplete or inconsistent reverse values must retry the whole scope."""
        scope = {str(i) for i in range(129)}
        prefix = generation_prefix("active")
        self.posting("x509_subject:cn=example", *scope)
        for uid in scope:
            self.posting(f"coverage:{uid}")
            self.store.strings[prefix + f"coverage:{uid}"] = "v1"
            self.posting(f"x509_subjects:{uid}", "cn=example")
        query = "x509_subject.lk:example"
        self.check_cost(query, scope, scope, Budget(280, 14, 0))
        for stale in (set(), {"cn=stale"}):
            with self.subTest(stale=stale):
                self.store.sets[prefix + "x509_subjects:42"] = stale
                self.store.scans.clear()
                self.assertEqual(self.match(query, scope), scope)
                self.assertTrue(self.store.scans)

    def test_batch_substring_cache_stores_keys_only(self):
        """Only visible keys survive between batches, not the previous UID matches."""
        self.posting("x509_subject:cn=example", "a", "b", generation="parent")
        self.posting("x509_subject:cn=example2", "deleted", generation="parent")
        self.posting("x509_subject:cn=example2")
        criteria = self.view.parse_query("x509_subject.lk:example")[0]
        planner = CandidatePlanner(self.indexer, criteria)
        self.assertEqual(planner.execute_batch(["a"]), {"a"})
        self.assertEqual(planner.execute_batch(["b", "deleted"]), {"b"})
        self.assertEqual(len(self.store.scans), 2)

    def test_prefix_reordering_preserves_forward_only_match(self):
        """Reducing a large window below 128 cannot hide a missing title pair."""
        self.posting("http_server:nginx", "0")
        self.posting("http_title:portal", "0", generation="parent")
        self.posting("coverage:0")
        self.store.strings[generation_prefix("active") + "coverage:0"] = "v1"
        query = "http_title.lk:portal AND http_server.bg:ng"
        self.assertEqual(self.match(query, {str(i) for i in range(129)}), {"0"})

    def test_batched_debug_accumulates_without_retaining_steps(self):
        """Keep per-predicate costs even when a later batch short-circuits."""
        self.posting("port:443", "a", "outside")
        self.posting("x509_subject:cn=example", "a")
        criteria = self.view.parse_query("port:443 x509_subject.lk:example")[0]
        with ExitStack() as cleanup:
            stats = SearchDiagnostics(cleanup)
            stats.instrument(self.indexer.r)
            planner = CandidatePlanner(self.indexer, criteria, diagnostics=stats)
            self.assertEqual(planner.execute_batch(["a"]), {"a"})
            self.assertEqual(planner.execute_batch(["b"]), set())
        self.assertEqual(len(stats.planner["steps"]), 1)
        totals = stats.planner["batch_totals"]
        self.assertEqual(totals["p1"]["smismember"]["calls"], 2)
        self.assertEqual(totals["p2"]["substring_scan"]["calls"], 1)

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
        # Only matching keys need ownership probes, even without UID coverage.
        for field in CATALOGUES:
            self.check_cost(f"{field}.lk:trellix", scope, {"0"}, Budget(9, 6, 2))
        self.check_cost(TITLE_OR_CERT, scope, {"0"}, Budget(27, 18, 6))
        self.check_cost("x509_subject.lk:absent", {"0"}, set(), Budget(5, 3, 2))
        self.check_cost(
            "http_title.bg:other-", scope, scope - {"0"}, Budget(2200, 325, 2)
        )
        # A standalone export predicate should not seed from unrelated postings.
        self.check_cost("x509_subject.lk:trellix", None, {"0"}, Budget(5, 3, 2))
