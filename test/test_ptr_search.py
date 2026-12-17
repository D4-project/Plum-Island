"""Verify PTR history, scope and filters through the production indexer."""

import ipaddress
from test.test_reimport_history import MemoryStore
from unittest import TestCase

from app.utils.index_reconciliation import load_document, merge_history, remove_document
from app.utils.kvrocks import KVrocksIndexer
from app.utils.ptr_index import read_ptr_history
from app.utils.result_parser import parse_json, prepare_kvrocks_document
from app.utils.search_existence import evaluate_observation_batch, plan_terms
from app.utils.search_plan import CandidatePlanner, build_plan
from app.views import KVSearchView

IP = "8.8.8.8"


class PtrStore(MemoryStore):
    """Provide the additional commands used by the PTR read path."""

    def scard(self, key):
        """Count indexed members."""
        return len(self.smembers(key))

    def sismember(self, key, value):
        """Check reverse membership."""
        return value in self.smembers(key)

    def zrange(self, key, start, end, withscores=False):
        """Read an inclusive sorted-set range."""
        rows = sorted(self.data.get(key, {}).items(), key=lambda row: (row[1], row[0]))
        selected = rows[start : end + 1 if end != -1 else None]
        return selected if withscores else [member for member, _ in selected]

    def zrangebyscore(self, key, minimum, maximum):
        """Read entries in the requested score range."""
        return [
            member
            for member, score in self.zrange(key, 0, -1, withscores=True)
            if minimum <= score <= maximum
        ]

    def zrem(self, key, *members):
        """Remove evidence when its capture is purged."""
        for member in members:
            self.data.get(key, {}).pop(member, None)


class PtrSearchTest(TestCase):
    """Observe host changes, multiple current PTRs, and replays."""

    def setUp(self):
        self.store = PtrStore()
        self.indexer = KVrocksIndexer.__new__(KVrocksIndexer)
        self.indexer.r = self.store

    @staticmethod
    def capture(uid, names, at, ip=IP, port="443"):
        """Parse a scanner capture through the normal Kvrocks preparation path."""
        source = {
            "id": uid,
            "ip": ip,
            "body": {
                "endtime": at,
                "hostnames": [{"type": "PTR", "name": name} for name in names]
                + [{"type": "user", "name": "requested.example.org"}],
                "ports": [{"portid": port, "protocol": "tcp"}],
            },
        }
        return prepare_kvrocks_document(source, parse_json(source, {}))

    def compile_query(self, query):
        """Use the same parser as the search page."""
        criteria, valid, error = KVSearchView().parse_query(query)
        self.assertTrue(valid, error)
        return criteria

    def test_existing_hostname_fields_include_ptr(self):
        """PTR remains part of generic hostname enrichment."""
        doc = self.capture("current", ["reverse.example.org"], 100)
        self.assertIn("reverse.example.org", doc["fqdn"])
        self.assertIn("reverse", doc["host"])
        self.assertIn("example.org", doc["domain"])
        self.assertEqual(doc["fqdn_requested"], ["requested.example.org"])

    def test_scoped_and_unscoped_filters(self):
        """Latest is independent of candidate ports and old names remain searchable."""
        self.indexer.add_documents_batch(
            [
                self.capture("old", ["Old.Example.ORG."], 100, port="22"),
                self.capture("new", ["MX.Example.org.", "mail.example.org"], 200),
                self.capture("no-ptr", [], 300),
                self.capture("other", ["old.example.org"], 150, ip="1.1.1.1"),
            ]
        )
        cases = {
            "ptr.lk:EXAMPLE.org": {"old", "new", "other"},
            "ptr.like:EXAMPLE.org": {"old", "new", "other"},
            "ptr.bg:old": {"old", "other"},
            "ptr.begin:old": {"old", "other"},
            "ptr:old.example.org.": {"old", "other"},
            "lastptr.begin:mail": {"old", "new", "no-ptr"},
            "lastptr.like:mx.example": {"old", "new", "no-ptr"},
            "lastptr.lk:mx.example": {"old", "new", "no-ptr"},
            "lastptr:mx.example.org.": {"old", "new", "no-ptr"},
            "lastptr.bg:old": {"other"},
            "ip:8.8.8.8 port:22 AND lastptr.bg:mx AND NOT ptr.bg:mail": {"old"},
            "ptr.bg:old OR lastptr.bg:mx": {"old", "new", "no-ptr", "other"},
            "ptr.bg:mx*": set(),
        }
        for query, expected in cases.items():
            with self.subTest(query=query):
                criteria = self.compile_query(query)
                self.assertEqual(
                    CandidatePlanner(self.indexer, criteria).execute(), expected
                )
                self.assertEqual(
                    CandidatePlanner(
                        self.indexer, criteria, scope={"old", "other"}
                    ).execute(),
                    expected & {"old", "other"},
                )
        self.assertFalse(KVSearchView().parse_query("lastptr.lk:")[1])
        self.assertEqual(
            set(self.indexer.get_uids_by_criteria({"lastptr.bg": ["mx", "mail"]})),
            {"old", "new", "no-ptr"},
        )

    def test_uid_reuse_and_out_of_order_replay(self):
        """Observation timestamps and historical names survive replay and rebuilding."""
        first = self.capture("same", ["old.example.org", "OLD.example.org."], 100)
        second = self.capture("same", ["new.example.org"], 200)
        later = self.capture("same", [], 300)
        self.indexer.add_documents_batch([second, first, later])
        self.indexer.add_documents_batch(
            [self.capture("same", ["new.example.org"], 150)]
        )
        expected = [
            {"name": "new.example.org", "last_seen": 200},
            {"name": "old.example.org", "last_seen": 100},
        ]
        self.assertEqual(read_ptr_history(self.store, IP), expected)
        self.assertEqual(self.store.hgetall("doc:same")["last_seen"], "300")
        before = load_document(self.store, "same")
        merge_history(later, before)
        rebuilt = PtrStore()
        self.indexer.r = rebuilt
        self.indexer.add_documents_batch([later])
        self.assertEqual(read_ptr_history(rebuilt, IP), expected)

    def test_ipv6_history_uses_one_address_spelling(self):
        """IPv6 observations remain visible through a differently spelled IP."""
        self.indexer.add_documents_batch(
            [
                self.capture(
                    "ip6", ["mx.example.org"], 100, ip="2001:4860:0:0:0:0:0:8888"
                )
            ]
        )
        self.assertEqual(
            read_ptr_history(self.store, "2001:4860::8888"),
            [{"name": "mx.example.org", "last_seen": 100}],
        )
        self.assertEqual(self.indexer.get_ptr_uids("lastptr.bg", "mx"), {"ip6"})

    def test_scoped_observation_metadata_and_purge(self):
        """The evidence reader agrees with normal search before and after purge."""
        self.indexer.add_documents_batch(
            [
                self.capture("old", ["old.example.org"], 100),
                self.capture("new", ["new.example.org"], 200),
            ]
        )
        criteria = self.compile_query("ptr.bg:old lastptr.bg:new")
        terms = tuple(plan_terms(build_plan(criteria, scoped_membership=True)))
        candidates = [("old", ipaddress.ip_address(IP))]
        _, _, matches = next(
            evaluate_observation_batch(self.indexer, terms, candidates)
        )
        self.assertTrue(all(matches.values()))
        remove_document(self.store, "new", load_document(self.store, "new"))
        self.assertEqual(self.store.smembers("ptr:new.example.org"), set())
        self.assertEqual(
            read_ptr_history(self.store, IP),
            [{"name": "old.example.org", "last_seen": 100}],
        )
        self.assertEqual(self.indexer.get_ptr_uids("lastptr.bg", "old"), {"old"})
