"""Virtual hosts share a port UID but retain distinct historical evidence."""

import json
from unittest import TestCase
from unittest.mock import Mock, patch

from app.utils import requested_history
from app.utils.discovery_count import count_ips
from app.utils.filtered_query import ScanTargetOptions
from app.utils.filtered_scans import _page_candidates, filtered_candidates
from app.utils.result_parser import prepare_kvrocks_document
from app.utils.search_existence import chronological_observation_batches
from app.utils.tag_reconciliation import RulePlan
from app.views import IPDetailView, KVSearchView
from test.test_kvrocks_document_index import CaptureStore
from test.test_kvrocks_search import make_indexer, isolated_search_view
from test.test_tag_reconciliation import snapshot


class RequestedHistoryTest(TestCase):
    def setUp(self):
        self.ip = "192.0.2.1"
        self.a, self.b = "a.example.org", "b.example.org"
        self.docs = [
            self.doc([self.a], 10),
            self.doc([self.b], 20),
            self.doc([], 30),
            self.doc([self.a], 9),
        ]
        self.writer = make_indexer()
        self.writer.r = self.store = CaptureStore()
        self.store.data.clear()
        self.writer.add_documents_batch(self.docs)

        self.load_index()

    def load_index(self):
        self.index = make_indexer()
        for key, value in self.store.data.items():
            dest = self.index.r.strings
            if isinstance(value, set):
                dest = self.index.r.sets
            elif isinstance(value, dict):
                dest = (
                    self.index.r.sorted_sets
                    if key.endswith("_index") or key == requested_history.TIMELINE
                    else self.index.r.hashes
                )
            dest[key] = value
        self.view = isolated_search_view(self.index)

    def doc(self, names, stamp):
        return {
            "uid": "shared",
            "ip": self.ip,
            "port": ["443"],
            "fqdn_requested": names,
            "domain_requested": ["example.org"] if names else [],
            "last_seen": stamp,
        }

    def criteria(self, expression):
        criteria, valid, error = KVSearchView().parse_query(expression)
        self.assertTrue(valid, error)
        return criteria

    def test_duplicates_order_bounds_and_direct(self):
        first = self.store.get("requested_history:shared")
        self.writer.add_documents_batch(self.docs[::-1], batch_size=1)
        self.assertEqual(
            json.loads(first), json.loads(self.store.get("requested_history:shared"))
        )
        for name, bounds in [(self.a, (9, 10)), (self.b, (20, 20)), ("", (30, 30))]:
            dates, choices, selected = IPDetailView.observation_scope(
                self.index, self.ip, name
            )
            self.assertEqual(choices, {self.a, self.b})
            self.assertEqual(selected, ["shared"])
            self.assertEqual(
                dates["shared"], dict(zip(("first_seen", "last_seen"), bounds))
            )
        self.assertEqual(self.store.smembers("all_uids"), {"shared"})

    def test_gui_export_count_use_group_dates_before_limit(self):
        for query, start, end, expected in [
            ("fqdn_requested:a.example.org", 9, 10, True),
            ("fqdn_requested:a.example.org", 19, 20, False),
            ("fqdn_requested:b.example.org", 9, 10, False),
            ("domain_requested:example.org", 12, 18, False),
            (
                "fqdn_requested:a.example.org AND fqdn_requested:b.example.org",
                0,
                30,
                False,
            ),
            ("port:443 AND NOT fqdn_requested:a.example.org", 20, 20, True),
            ("fqdn_requested.lk:example", 0, 30, True),
        ]:
            with self.subTest(query=query, start=start):
                for cap in ("", " limit:1"):
                    page = self.view.execute_search_page(query + cap, start, end)
                    export = self.view.execute_search(query + cap, start, end)
                    self.assertEqual(bool(page["results"]), expected)
                    self.assertEqual(bool(export["results"]), expected)
                count = count_ips(
                    self.index,
                    self.criteria(query),
                    {"from_ts": start, "to_ts": end},
                    None,
                    lambda _: None,
                )
                self.assertEqual(
                    (count["count"], count["matched_observations"]),
                    (int(expected), int(expected)),
                )
        page = self.view.execute_search_page("fqdn_requested:a.example.org", 10, 10)
        self.assertEqual(page["timestamps"][self.ip]["max_seen"], 10)
        self.assertEqual(page["requested_hostnames"], {"shared": [self.a]})
        self.assertFalse(
            self.view.execute_search_page("fqdn_requested:a.example.org", 9, 9)[
                "results"
            ]
        )
        self.assertTrue(
            self.view.execute_search("fqdn_requested:a.example.org", 9, 9)["results"]
        )
        self.assertTrue(self.view.execute_search_page("port:443", 30, 30)["results"])

    def test_limited_host_keeps_older_matching_capture(self):
        for uid, address, stamp in (
            ("other", self.ip, 5),
            ("competitor", "192.0.2.9", 7),
        ):
            store = self.index.r
            for key in ("fqdn_requested:" + self.a, "ip:" + address):
                store.sets.setdefault(key, set()).add(uid)
            store.sets["fqdn_requesteds:" + uid] = {self.a}
            store.strings["uid:" + uid] = address
            store.hashes["doc:" + uid] = {
                "ip": address,
                "first_seen": stamp,
                "last_seen": stamp,
            }
            for key in ("first_seen_index", "last_seen_index"):
                store.sorted_sets[key][uid] = stamp
        query = "fqdn_requested:" + self.a + " limit:1"
        for read in (self.view.execute_search, self.view.execute_search_page):
            results = read(query, 0, 30)
            self.assertEqual(set(results["results"]), {self.ip})
            self.assertEqual(set(results["results"][self.ip]), {"shared", "other"})

    def test_legacy_global_bounds_cannot_date_an_unknown_name(self):
        from app.utils.index_reconciliation import merge_history

        prior = dict(self.doc([self.a], 100), first_seen=1)
        incoming = self.doc([self.b], 80)
        merge_history(incoming, prior)
        ledger = incoming["_requested_history"]
        self.assertEqual(
            requested_history.project(ledger, self.a),
            {"first_seen": None, "last_seen": None},
        )
        self.assertEqual(
            requested_history.project(ledger, self.b),
            {"first_seen": 80, "last_seen": 80},
        )
        self.assertEqual((incoming["first_seen"], incoming["last_seen"]), (1, 100))
        doc = self.doc([self.a], None)
        self.writer.add_documents_batch([doc])
        self.assertIn(self.a, self.store.smembers("fqdn_requesteds:shared"))

    def test_source_for_another_scope_keeps_raw_evidence_separate(self):
        body = {
            "hostnames": [
                {"type": "user", "name": self.b},
                {"type": "PTR", "name": "rdns.test"},
            ],
            "ports": [{"portid": "443"}],
            "endtime": 20,
        }
        self.assertFalse(requested_history.source_matches({"body": body}, self.a))
        self.assertEqual(
            requested_history.scoped_body(body, self.a),
            {"hostnames": [{"type": "user", "name": self.a}], "ports": body["ports"]},
        )
        self.assertEqual(body["endtime"], 20)

    def test_profile_only_selects_matching_names_and_resumes(self):
        meili = Mock()
        self.index.r.strings["scan_port:shared"] = json.dumps(
            {"open_tcp_port": 443, "tags": []}
        )
        for query, start, end, expected in [
            ("fqdn_requested:a.example.org AND port:443", 0, 30, {self.a}),
            ("port:443 AND domain_requested:example.org", 10, 10, {self.a}),
        ]:
            criteria = self.criteria(query)
            with patch("app.utils.search_existence.BATCH_SIZE", 1):
                pages = list(
                    chronological_observation_batches(self.index, criteria, start, end)
                )
                resumed = list(
                    chronological_observation_batches(
                        self.index, criteria, start, end, resume=pages[0][2]
                    )
                )
            self.assertEqual(resumed, pages[1:])
            found = set()
            for plan, matches, _, _ in pages:
                for _, _, name, _ in _page_candidates(
                    self.index,
                    meili,
                    plan,
                    matches,
                    criteria,
                    {},
                    ({self.a: 1, self.b: 2}, [], []),
                    [None],
                ):
                    found.add(name)
            self.assertEqual(found, expected)
        meili.get_document.assert_not_called()

    def test_missing_hostname_date_never_triggers_a_raw_lookup(self):
        """Date eligibility comes from Kvrocks even when the port summary is absent."""
        key = "requested_history:shared"
        history = json.loads(self.index.r.strings[key])
        history[requested_history.group_key([self.a], ["example.org"])] = [None, None]
        self.index.r.strings[key] = json.dumps(history)
        meili = Mock()
        meili.get_document.side_effect = AssertionError("Unexpected raw report lookup")
        criteria = self.criteria("fqdn_requested:a.example.org AND port:443")
        for limit in (None, 1):
            with self.subTest(limit=limit):
                matches = filtered_candidates(
                    self.index,
                    meili,
                    criteria,
                    0,
                    30,
                    {},
                    selection=({self.a: 1}, [], []),
                    options=ScanTargetOptions(limit=limit),
                )
                self.assertEqual(list(matches), [])
        meili.get_document.assert_not_called()

    def test_distinct_groups_never_combine_rule_contributions(self):
        both = f"fqdn_requested:{self.a} AND fqdn_requested:{self.b}"
        plan = RulePlan(
            snapshot(
                [
                    ("a", f"fqdn_requested:{self.a}", ["type:a"]),
                    ("dep", f"tag:type:a AND fqdn_requested:{self.b}", ["type:dep"]),
                    ("both", both, ["type:pair"]),
                ]
            )
        )
        history = json.loads(self.store.get("requested_history:shared"))
        doc = dict(self.docs[-1], _requested_history=history)
        self.assertEqual(plan.evaluate(doc)[0], ["type:a"])
        history[requested_history.group_key([self.a, self.b], ["example.org"])] = [
            40,
            40,
        ]
        single_report = dict(doc, fqdn_requested=[self.a, self.b])
        del single_report["_requested_history"]
        self.assertIn("type:pair", plan.evaluate(doc)[0])
        self.assertEqual(plan.evaluate(doc), plan.evaluate(single_report))

    def test_domain_and_conjunction_only_select_the_names_that_match(self):
        a, b, c = "a.example.org.", "b.example.net", "c.example.com"
        document = dict(
            self.doc([a, b, c], 40),
            domain_requested=["example.org", "example.net", "example.com"],
        )
        self.writer.add_documents_batch([document])
        self.load_index()
        for expression, expected in (
            ("domain_requested:example.org", {a}),
            ("domain_requested:example.org AND fqdn_requested:b.example.net", {a, b}),
        ):
            pages = chronological_observation_batches(
                self.index, self.criteria(expression), 40, 40
            )
            self.assertEqual(
                {
                    name
                    for _, rows, _, _ in pages
                    for _, _, row in rows
                    for name in row.target_names
                },
                expected,
            )

    def test_source_with_only_starttime_is_visible_at_its_scoped_date(self):
        self.store.data.clear()
        doc = prepare_kvrocks_document(
            {"body": {"starttime": 80}}, self.doc([self.a], None), tag_rules=[]
        )
        self.writer.add_documents_batch([doc])
        self.load_index()
        expression = "fqdn_requested:" + self.a
        self.assertIn(
            self.ip, self.view.execute_search_page(expression, 80, 80)["results"]
        )
        pages = chronological_observation_batches(
            self.index, self.criteria(expression), 80, 80
        )
        self.assertEqual(
            [uid for _, rows, _, _ in pages for uid, _, _ in rows], ["shared"]
        )
