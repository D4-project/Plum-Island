"""Exercise search pages, exports and diagnostics using an in-memory index."""

import copy
import unittest
from unittest.mock import patch

from test.test_kvrocks_search import (
    isolated_search_view,
    make_indexer,
    managed_reader,
)
from search_debug import debug_requested


class SearchConsumerTest(unittest.TestCase):  # pylint: disable=too-many-public-methods
    """Real view execution, real indexer, in-memory backend with explicit UID sets."""

    def setUp(self):
        """Seed a small set of hosts with overlapping observation history."""
        self.indexer = make_indexer()
        self.view = isolated_search_view(self.indexer)
        self.add_doc(
            "u1", "8.8.8.8", (100, 200), {"http_server": "nginx", "port": "443"}
        )
        self.add_doc(
            "u2", "8.8.8.8", (100, 200), {"http_server": "apache", "port": "80"}
        )
        self.add_doc(
            "u3", "9.9.9.9", (200, 300), {"http_server": "apache", "port": "443"}
        )
        self.add_doc(
            "span", "1.1.1.1", (50, 350), {"http_server": "nginx", "port": "443"}
        )

    def add_doc(self, uid, ip, dates, fields):
        """Seed one capture and its matching field, address and timestamp keys."""
        first, last = dates
        client = self.indexer.r
        criteria_keys = [f"{name}:{value}" for name, value in fields.items()]
        for key in (f"ip:{ip}", *criteria_keys, "all_uids"):
            client.sets.setdefault(key, set()).add(uid)
        client.sets.setdefault("all_ips", set()).add(ip)
        client.strings[f"uid:{uid}"] = ip
        client.hashes[f"doc:{uid}"] = {"ip": ip, "first_seen": first, "last_seen": last}
        client.sorted_sets.setdefault("first_seen_index", {})[uid] = first
        client.sorted_sets.setdefault("last_seen_index", {})[uid] = last

    def test_query_limit_stops_at_distinct_ips_across_windows_and_pages(self):
        """Apply the query cap across pages and disjoint time windows."""
        self.add_doc(
            "older", "7.7.7.7", (50, 180), {"http_server": "nginx", "port": "443"}
        )
        query = "port:443 limit:2"
        first = self.view.execute_search_page(query, 0, 300, limit=1)
        self.assertEqual(list(first["results"]), ["9.9.9.9"])
        self.assertTrue(first["pagination"]["has_more"])
        final = self.view.execute_search_page(
            query, 0, 300, seen_ips=first["results"], limit=1
        )
        self.assertEqual(list(final["results"]), ["8.8.8.8"])
        self.assertFalse(final["pagination"]["has_more"])
        self.assertIsNone(final["pagination"]["next_cursor"])
        self.add_doc(
            "recent", "6.6.6.6", (40, 100000), {"http_server": "nginx", "port": "443"}
        )
        first = self.view.execute_search_page(query, 0, 100000)
        self.assertEqual(list(first["results"]), ["6.6.6.6"])
        final = self.view.execute_search_page(
            query,
            0,
            100000,
            cursor_ts=first["pagination"]["next_cursor"],
            seen_ips=first["results"],
        )
        self.assertEqual(list(final["results"]), ["1.1.1.1"])
        self.assertFalse(final["pagination"]["has_more"])

    def test_query_limit_breaks_ties_and_preserves_history_without_older_scan(self):
        """Finish timestamp ties and read history only for the selected IP."""
        for i in range(1, 80):
            self.add_doc(
                f"tie{i}",
                f"5.5.5.{i}",
                (100, 400),
                {"http_server": "nginx", "port": "443"},
            )
        self.add_doc(
            "other", "5.5.5.1", (50, 100), {"http_server": "nginx", "port": "443"}
        )
        full = self.view.execute_search_page("port:443", 50, 400)["results"]
        limited = self.view.execute_search_page("port:443 AND LIMIT:1", 50, 400)
        self.assertEqual(list(limited["results"]), list(full)[:1])
        self.assertEqual(set(limited["results"]["5.5.5.1"]), {"tie1", "other"})
        self.assertEqual(
            [
                r
                for r in self.indexer.r.direct_reads
                if isinstance(r, tuple) and r[0] == "zrev"
            ],
            [("zrev", 400, 50, 32), ("zrev", 400, 400, 64)],
        )
        self.assertIn(("sscan", "ip:5.5.5.1", 256), self.indexer.r.direct_reads)
        self.assertFalse(limited["pagination"]["has_more"])

    def test_query_limit_export_preserves_date_overlap_and_missing_results(self):
        """Compare capped exports with the prefix of the uncapped result."""
        for query in (
            "port:443",
            "http_server.bg:nginx",
            "port:443 AND NOT http_server:apache",
        ):
            full = self.view.execute_search(query, 200, 300)["results"]
            limited = self.view.execute_search(query + " limit:1", 200, 300)["results"]
            self.assertEqual(list(limited), list(full)[:1])
            self.assertEqual(
                set(next(iter(limited.values()))), set(next(iter(full.values())))
            )
        missing = self.view.execute_search_page("port:999 limit:3", 0, 300)
        self.assertEqual(missing["results"], {})
        self.assertFalse(missing["pagination"]["has_more"])

    def test_limit_probes_large_tag_and_banner_sets_and_reuses_prefix(self):
        """Bound reads of broad tag and banner postings while applying the cap."""
        client = self.indexer.r
        unrelated = {f"outside-{i}" for i in range(500)}
        client.sets["tag:proto:vnc"] = unrelated | {"u1"}
        client.sets["banner:rfb 003.008"] = unrelated | {"u1"}
        for i in range(70):
            uid = f"recent-{i}"
            self.add_doc(
                uid, f"5.5.5.{i}", (300, 400), {"http_server": "other", "port": "80"}
            )
            client.sets["tag:proto:vnc"].add(uid)
        query = 'tag:proto:vnc banner.bg:"RFB 0" limit:1'
        result = self.view.execute_search_page(query, 0, 400)
        self.assertEqual(list(result["results"]), ["8.8.8.8"])
        self.assertNotIn("tag:proto:vnc", client.direct_reads)
        self.assertNotIn("banner:rfb 003.008", client.direct_reads)
        self.assertEqual(client.scans.count(("banner:rfb 0*", None)), 1)

    def test_requested_hostname_substring_avoids_repeated_catalogue_scans(self):
        """Preserve results for both paired and forward-only hostname postings."""
        store = self.indexer.r
        query = "tag:proto:tls AND port:443 AND fqdn_requested.lk:."
        for i in range(400):
            uid = f"host-{i}"
            self.add_doc(
                uid,
                f"192.0.2.{i % 200}",
                (1, 1000 - i),
                {"http_server": "", "port": "443"},
            )
            store.sets.setdefault("tag:proto:tls", set()).add(uid)
            store.strings[f"coverage:{uid}"] = "profile"
            if i >= 300 or i == 195:
                name = f"host-{i}.example"
                store.sets[f"fqdn_requesteds:{uid}"] = {name}
                store.sets[f"fqdn_requested:{name}"] = {uid}
        full = self.view.execute_search_page(query, 1, 1000)["results"]
        expected = list(full)[:15]
        managed_reader(self.indexer)
        for forward_only in (False, True):
            with self.subTest(forward_only=forward_only):
                if forward_only:
                    del store.strings["coverage:host-0"]
                    del store.sets["fqdn_requesteds:host-195"]
                    del store.strings["coverage:host-195"]
                store.scans.clear()
                page = self.view.execute_search_page(
                    query + " limit:15", 1, 1000, limit=15
                )
                self.assertEqual(list(page["results"]), expected)
                for ip in expected:
                    self.assertEqual(set(page["results"][ip]), set(full[ip]))
                self.assertIsNone(page["pagination"]["next_cursor"])
                self.assertEqual(len(store.scans), int(forward_only))

    def test_total_limit_is_a_search_directive(self):
        """Parse a result cap without including it in the matching criteria."""
        valid = 'http_title:"text limit:0" OR port:443 since:7 AND LIMIT:25'
        _, ok, error, cap = self.view.parse_search_query(valid)
        self.assertTrue(ok, error)
        self.assertEqual(cap, 25)
        for query in (
            "limit:0",
            "limit:-1",
            "limit:hi",
            "limit:２",
            "limit:1 limit:2",
            "OR limit:1",
            "NOT limit:5",
            "(limit:3)",
            "limit:3 AND",
        ):
            with self.subTest(query=query):
                self.assertFalse(self.view.parse_search_query("port:443 " + query)[1])
        self.assertFalse(self.view.parse_search_query("limit:4")[1])
        self.assertFalse(
            self.view.parse_query("port:443 limit:4", for_tag_rule=True)[1]
        )

    def test_or_and_case_normalization_and_same_ip_separation(self):
        """Keep Boolean matching at capture scope until results are grouped by IP."""
        full = self.view.execute_search(
            "http_server.bg:NGINX OR http_server.lk:apache port:443", 200, 300
        )
        self.assertTrue(full["status"])
        self.assertEqual(
            {uid for uids in full["results"].values() for uid in uids},
            {"u1", "u3", "span"},
        )
        self.assertEqual(
            self.view.execute_search("http_server.bg:nginx port:80", 200, 300)[
                "results"
            ],
            {},
        )

    def test_overlap_export_path_and_last_seen_page_remain_distinct(self):
        """Preserve the different time windows used by pages and full exports."""
        full = self.view.execute_search("http_server.lk:n", 200, 300)
        page = self.view.execute_search_page("http_server.lk:n", 200, 300)
        self.assertEqual(set(full["results"]), {"8.8.8.8", "1.1.1.1"})
        self.assertEqual(page["results"], {"8.8.8.8": ["u1"]})
        self.assertEqual(page["timestamps"]["8.8.8.8"]["max_seen"], 200)

    def test_title_and_certificate_disjunction_across_pages_and_export(self):
        """Deduplicate one UID matching two fields without merging same-IP UIDs."""
        self.add_doc(
            "title", "192.0.2.1", (150, 200), {"http_title": "trellix console"}
        )
        self.add_doc("subject", "192.0.2.1", (210, 220), {"x509_subject": "cn=trellix"})
        self.add_doc(
            "both",
            "192.0.2.2",
            (290, 300),
            {"x509_subject": "cn=trellix", "x509_issuer": "o=trellix"},
        )
        self.add_doc("overlap", "192.0.2.3", (190, 310), {"x509_issuer": "o=trellix"})
        query = 'http_title.lk:"Trellix" OR x509_subject.lk:"Trellix" OR x509_issuer.lk:"Trellix"'
        first = self.view.execute_search_page(query, 200, 300, limit=1)
        self.assertEqual(first["results"], {"192.0.2.2": ["both"]})
        self.assertTrue(first["pagination"]["has_more"])
        second = self.view.execute_search_page(
            query,
            200,
            300,
            cursor_ts=first["pagination"]["next_cursor"],
            seen_ips=set(first["results"]),
            limit=1,
        )
        self.assertEqual(set(second["results"]), {"192.0.2.1"})
        self.assertCountEqual(second["results"]["192.0.2.1"], ["subject", "title"])
        self.assertFalse(second["pagination"]["has_more"])
        capped = self.view.execute_search_page(query + " limit:1", 200, 300)
        self.assertEqual(capped["results"], first["results"])
        self.assertFalse(capped["pagination"]["has_more"])
        exported = self.view.execute_search(query, 200, 300)
        self.assertEqual(
            {ip: sorted(uids) for ip, uids in exported["results"].items()},
            {
                "192.0.2.1": ["subject", "title"],
                "192.0.2.2": ["both"],
                "192.0.2.3": ["overlap"],
            },
        )

    def test_prefix_disjunction_and_exclusion_through_debug_page_and_export(self):
        """Compare Boolean prefix matching across exports, pages and debug."""
        self.indexer.r.sets.update(
            {
                "http_title:aem sign in": {"u1", "span"},
                "http_title:aem sign in admin": {"u2"},
                "http_title:crxde lite": {"u3"},
                "http_title:welcome to crxde lite": {"u2"},
            }
        )
        query = '(http_title.bg:"AEM Sign In" OR http_title.begin:"CRXDE Lite") AND NOT port:80'
        full = self.view.execute_search(query, 200, 300)
        page = self.view.execute_search_page(query + " debug", 200, 300, limit=1)
        self.assertEqual(set(full["results"]), {"1.1.1.1", "8.8.8.8", "9.9.9.9"})
        self.assertEqual(page["results"], {"9.9.9.9": ["u3"]})
        self.assertTrue(page["pagination"]["stopped_in_window"])
        next_page = self.view.execute_search_page(
            query, 200, 300, cursor_ts=300, seen_ips={"9.9.9.9"}, limit=1
        )
        self.assertEqual(next_page["results"], {"8.8.8.8": ["u1"]})
        self.assertFalse(next_page["pagination"]["has_more"])
        self.assertEqual(
            [pattern for pattern, _ in self.indexer.r.scans],
            ["http_title:aem sign in*", "http_title:crxde lite*"] * 3,
        )

    def test_scoped_substring_preserves_pages_and_exports_after_an_exact_seed(self):
        """Compare substring filtering within the exact seed in both consumers."""
        store = managed_reader(self.indexer)
        for uid, value in (
            ("u1", "nginx"),
            ("u2", "apache"),
            ("u3", "apache"),
            ("span", "nginx"),
        ):
            store.sets[f"http_servers:{uid}"] = {value}
            store.strings[f"coverage:{uid}"] = "profile"
        query = "port:443 AND (http_server.lk:ginx OR http_server.lk:pache)"
        page = self.view.execute_search_page(query + " debug", 200, 300, limit=1)
        full = self.view.execute_search(query, 200, 300)
        self.assertEqual(page["results"], {"9.9.9.9": ["u3"]})
        self.assertTrue(page["pagination"]["stopped_in_window"])
        self.assertNotIn("SCAN", page["debug"]["kvrocks"]["commands"])
        self.assertEqual(set(full["results"]), {"1.1.1.1", "8.8.8.8", "9.9.9.9"})
        self.assertEqual(store.scans, [])

    def test_adjacent_windows_and_repeated_ip(self):
        """Keep a capture on the window boundary and deduplicate IPs across pages."""
        self.add_doc(
            "recent", "8.8.8.8", (86402, 86402), {"http_server": "nginx", "port": "443"}
        )
        self.add_doc(
            "boundary",
            "4.4.4.4",
            (86400, 86400),
            {"http_server": "nginx", "port": "443"},
        )
        self.add_doc(
            "next", "5.5.5.5", (86399, 86399), {"http_server": "nginx", "port": "443"}
        )
        first = self.view.execute_search_page("http_server.bg:nginx", 0, 172799)
        self.assertEqual(set(first["results"]), {"8.8.8.8", "4.4.4.4"})
        self.assertEqual(first["pagination"]["next_cursor"], 86399)
        second = self.view.execute_search_page(
            "http_server.bg:nginx",
            0,
            172799,
            cursor_ts=86399,
            seen_ips=set(first["results"]),
        )
        self.assertEqual(set(second["results"]), {"5.5.5.5", "1.1.1.1"})
        self.assertFalse(second["pagination"]["has_more"])

    def test_over_100_ips_continue_same_window_and_full_export_set(self):
        """Continue a partly returned window while retaining the whole export."""
        for number in range(105):
            self.add_doc(
                f"extra{number}",
                f"10.0.0.{number + 1}",
                (200, 250),
                {"http_server": "nginx", "port": "443"},
            )
        full = self.view.execute_search("http_server.bg:nginx", 200, 300)
        first = self.view.execute_search_page("http_server.bg:nginx", 200, 300)
        self.assertEqual(len(full["results"]), 107)
        self.assertEqual(len(first["results"]), 100)
        self.assertTrue(first["pagination"]["stopped_in_window"])
        self.assertEqual(first["pagination"]["next_cursor"], 300)
        second = self.view.execute_search_page(
            "http_server.bg:nginx",
            200,
            300,
            cursor_ts=300,
            seen_ips=set(first["results"]),
        )
        self.assertEqual(len(second["results"]), 6)
        self.assertFalse(set(first["results"]) & set(second["results"]))
        self.assertEqual(second["pagination"]["next_cursor"], 199)
        self.assertFalse(second["pagination"]["has_more"])

    def test_debug_preserves_pages_exports_and_transport(self):
        """Require debug to preserve responses and backend operations."""
        query = 'http_server.lk:"nginx" OR http_server:apache port:443'
        for method in (self.view.execute_search_page, self.view.execute_search):
            for kwargs in ({}, {"cursor_ts": 300, "seen_ips": {"9.9.9.9"}, "limit": 1}):
                if method == self.view.execute_search and kwargs:
                    continue
                with self.subTest(method=method.__name__, kwargs=kwargs):
                    plain = method(query, 200, 300, **kwargs)
                    self.indexer.r.direct_reads.clear()
                    self.indexer.r.scans.clear()
                    self.indexer.r.batches.clear()
                    measured = method("debug " + query, 200, 300, **kwargs)
                    measured_transport = copy.deepcopy(
                        (
                            self.indexer.r.direct_reads,
                            self.indexer.r.scans,
                            self.indexer.r.batches,
                        )
                    )
                    self.indexer.r.direct_reads.clear()
                    self.indexer.r.scans.clear()
                    self.indexer.r.batches.clear()
                    method(query, 200, 300, **kwargs)
                    self.assertEqual(
                        measured_transport,
                        (
                            self.indexer.r.direct_reads,
                            self.indexer.r.scans,
                            self.indexer.r.batches,
                        ),
                    )
                    self.assertNotIn("debug", plain)
                    measured.pop("debug", None)
                    measured.pop("processingTimeMs")
                    plain.pop("processingTimeMs")
                    self.assertEqual(measured, plain)
                    self.assertNotIn("execute_command", vars(self.indexer.r))
                    self.assertNotIn("pipeline", vars(self.indexer.r))

    def test_scoped_history_preserves_previous_full_and_paged_responses(self):
        """Compare scoped history with a full-history baseline."""
        # Many tied IPs force limit+1 continuation. Unrelated, newer history must
        # not change sorting; spanning intervals still differ between page/export.
        for number in range(105):
            ip = f"10.0.0.{number + 1}"
            self.add_doc(
                f"extra{number}",
                ip,
                (200, 250),
                {"http_server": "nginx", "port": "443"},
            )
            self.add_doc(
                f"history{number}",
                ip,
                (1, 900),
                {"http_server": "apache", "port": "80"},
            )
        # Incomplete indexes: preserve omission from timestamps without changing
        # matching UID results, and preserve null timestamps for missing docs.
        self.indexer.r.sets["ip:8.8.8.8"].remove("u1")
        del self.indexer.r.hashes["doc:u3"]
        self.indexer.r.hashes["doc:extra0"] = {"first_seen": "invalid"}

        def previous_timestamps(indexer, results_ip):
            """Independent reference: full history, then matching UID bounds."""
            result = {}
            for ip, uids in results_ip.items():
                history = indexer.get_timestamp_for_ip(ip)
                selected = {uid: history[uid] for uid in uids if uid in history}
                first = [row["first_seen"] for row in selected.values()]
                last = [row["last_seen"] for row in selected.values()]
                selected["min_seen"] = min(
                    (value for value in first if value is not None), default=None
                )
                selected["max_seen"] = max(
                    (value for value in last if value is not None), default=None
                )
                result[ip] = selected
            return result

        query = "http_server.bg:nginx OR http_server:apache port:443"

        for method in (self.view.execute_search, self.view.execute_search_page):
            seen = set()
            for _ in range(2 if method == self.view.execute_search_page else 1):
                kwargs = (
                    {"cursor_ts": 300, "seen_ips": seen}
                    if method == self.view.execute_search_page
                    else {}
                )
                with patch.object(
                    self.view,
                    "_build_timestamp_array",
                    side_effect=previous_timestamps,
                ):
                    # The old path reads all metadata and filters in the view.
                    previous = method(query, 200, 300, **kwargs)
                current = method(query, 200, 300, **kwargs)
                previous.pop("processingTimeMs")
                current.pop("processingTimeMs")
                self.assertEqual(current, previous)
                # Dict equality ignores key order; check the visible IP order too.
                self.assertEqual(list(current["results"]), list(previous["results"]))
                seen.update(current["results"])
        self.assertFalse(current["pagination"]["has_more"])

    def test_debug_continuation_beyond_100_ips(self):
        """Trace a continuation from within a full timestamp window."""
        for number in range(105):
            self.add_doc(
                f"extra{number}",
                f"10.0.0.{number + 1}",
                (200, 250),
                {"http_server": "nginx", "port": "443"},
            )
        seen = set()
        for expected_size in (100, 6):
            plain = self.view.execute_search_page(
                "http_server.bg:nginx", 200, 300, cursor_ts=300, seen_ips=seen
            )
            measured = self.view.execute_search_page(
                "debug http_server.bg:nginx", 200, 300, cursor_ts=300, seen_ips=seen
            )
            self.assertEqual(len(measured["results"]), expected_size)
            self.assertEqual(plain["results"], measured["results"])
            self.assertEqual(plain["pagination"], measured["pagination"])
            self.assertEqual(measured["debug"]["counts"]["returned_ips"], expected_size)
            seen.update(measured["results"])

    def test_debug_counts_full_sets_but_only_matching_ip_metadata(self):
        """Measure bulk matching while reading metadata for matching IPs only."""
        data = self.view.execute_search_page("http_server.lk:nginx debug", 200, 300)
        diagnostics = data["debug"]
        self.assertEqual(diagnostics["window"], {"from_ts": 200, "to_ts": 300})
        self.assertEqual(diagnostics["counts"]["window_uids"], 3)
        self.assertEqual(diagnostics["counts"]["matched_uids"], 1)
        self.assertEqual(diagnostics["counts"]["candidate_ips"], 1)
        self.assertEqual(diagnostics["counts"]["returned_ips"], 1)
        commands = diagnostics["kvrocks"]["commands"]
        self.assertEqual(commands["SCAN"]["reply_items"], 2)
        self.assertEqual(commands["SCAN"]["direct_calls"], 1)
        self.assertEqual(commands["SMEMBERS"]["direct_calls"], 1)
        # Full criterion set still read; IP membership and timestamps are scalar.
        self.assertEqual(commands["SMEMBERS"]["max_reply_items"], 2)
        self.assertEqual(commands["SMISMEMBER"]["pipeline_calls"], 1)
        self.assertEqual(commands["HMGET"]["pipeline_calls"], 1)
        self.assertNotIn("HGETALL", commands)
        self.assertEqual(commands["MGET"]["pipeline_calls"], 1)
        self.assertEqual(commands["SCARD"]["direct_calls"], 2)
        self.assertGreaterEqual(
            diagnostics["total_ms"], sum(diagnostics["stages_ms"].values())
        )
        self.assertIn("ip_history_timestamps", diagnostics["stages_ms"])
        # Diagnostics contain aggregates, never keys, IPs, UIDs or field values.
        for private in ("8.8.8.8", "nginx", "u1", "http_server:"):
            self.assertNotIn(private, str(diagnostics))

    def test_debug_directive_and_invalid_queries(self):
        """Reject unsupported directives and leave literal debug text searchable."""
        for query in ("debug", "since:1 debug", "debug OR port:443", 'debug port:"443'):
            self.assertFalse(self.view.execute_search_page(query, 200, 300)["status"])
        self.assertFalse(self.view.parse_query("debug port:443")[1])
        self.assertTrue(self.view.parse_query("http_title:debug")[1])
        self.assertFalse(debug_requested('http_title:"some debug text"'))
        self.assertTrue(debug_requested("port:443 DEBUG since:1"))
        parsed = self.view.parse_query(
            'DEBUG http_title:"some debug text" since:1',
            allow_since_directive=True,
            allow_debug_directive=True,
        )
        self.assertEqual(parsed[0], [{"http_title": ["some debug text"]}])
        empty = self.view.execute_search_page("debug port:999", 200, 300)
        self.assertTrue(empty["status"])
        self.assertEqual(empty["debug"]["counts"]["returned_ips"], 0)

    def test_debug_restores_client_after_backend_failure(self):
        """Restore the original backend methods after a measured request fails."""

        def fail(*_args, **_kwargs):
            """Simulate a backend failure during the request."""
            raise RuntimeError("backend unavailable")

        self.indexer.r.execute_command = fail
        with self.assertRaisesRegex(RuntimeError, "backend unavailable"):
            self.view.execute_search_page("debug port:443", 200, 300)
        self.assertIs(self.indexer.r.execute_command, fail)
        self.assertNotIn("pipeline", vars(self.indexer.r))
