"""Verify exact aggregate parity and bounded reads against the search index fixture."""

import unittest
from test.test_kvrocks_search import make_indexer
from unittest.mock import Mock, patch

from app.utils import discovery_count as counts
from app.views import KVSearchView


class CountTest(unittest.TestCase):
    """Include timestamp ties, multiple ports, repeated hosts and missing mappings."""

    def setUp(self):
        self.indexer = make_indexer()
        self.window = {"from_ts": 100, "to_ts": 110}
        self.indexer.r.sorted_sets["last_seen_index"] = {}

    def add(
        self, uid, ip, seen, *, port="443", tls=True
    ):  # pylint: disable=too-many-arguments
        """Store forward indexes and a UID mapping without any report metadata."""
        raw = self.indexer.r
        raw.sets.setdefault(f"port:{port}", set()).add(uid)
        if tls:
            raw.sets.setdefault("tag:proto:tls", set()).add(uid)
        if ip is not None:
            raw.strings[f"uid:{uid}"] = ip
        raw.sorted_sets["last_seen_index"][uid] = seen

    def count(self, query):
        """Run the same parser and aggregate used by Discovery."""
        criteria, valid, error, limit = KVSearchView().parse_search_query(query)
        self.assertTrue(valid, error)
        return counts.count_ips(self.indexer, criteria, self.window, limit, Mock())

    def test_same_uid_date_bounds_distinct_ips_and_caps(self):
        """A TLS tag on another port cannot make a 443-only observation match."""
        for i in range(7):
            self.add(f"repeat{i}", "192.0.2.1", 110)
        self.add("v6", "2001:db8::1", 100)
        self.add("other-port", "192.0.2.2", 101, port="8443")
        self.add("plain", "192.0.2.2", 101, tls=False)
        self.add("orphan", None, 105)
        self.add("early", "192.0.2.3", 99)
        self.add("late", "192.0.2.4", 111)
        query = "port:443 AND tag:proto:tls"
        with patch.object(counts, "BATCH_SIZE", 3):
            total = self.count(query)
            capped = self.count(query + " limit:1")
        self.assertEqual((total["count"], total["matched_observations"]), (2, 8))
        self.assertEqual((capped["count"], capped["matched_observations"]), (1, None))
        self.assertTrue(capped["limit_reached"])
        self.assertLess(capped["observations_examined"], total["observations_examined"])
        self.assertEqual(self.count(query + " limit:3"), total)
        self.assertEqual(self.count("port:22")["count"], 0)

    def test_total_exceeds_cursor_budget(self):
        """Keep all 10,001 distinct IPs while returning only scalar totals."""
        for i in range(10001):
            self.add(f"u{i}", f"2001:db8::{i + 1:x}", 101)
        result = self.count("port:443 AND tag:proto:tls")
        self.assertEqual(result["count"], 10001)
        self.assertEqual(result["matched_observations"], 10001)
        self.assertFalse(result["limit_reached"])

    def test_worker_failure_is_terminal_and_releases_capacity(self):
        """A failed job keeps its own status and the next request can complete."""
        state = {}
        raw = Mock()
        raw.get.side_effect = state.get

        def write(key, value, *, ex, xx=False):
            self.assertGreater(ex, 0)
            if xx and key not in state:
                return False
            state[key] = value
            return True

        raw.set.side_effect = write
        indexer = Mock(raw=raw)
        config = {"KVROCKS_HOST": "test", "KVROCKS_PORT": 1}
        with patch.object(counts, "KVrocksIndexer", return_value=indexer), patch.object(
            counts, "lease_reader_generation"
        ), patch.object(
            counts, "count_ips", side_effect=[RuntimeError(), {"count": 9}]
        ):
            with self.assertLogs(counts.logger, level="ERROR"):
                failed = counts.start_count(config, 7, [], self.window, None)
            self.assertEqual(failed["status"], "failed")
            self.assertNotIn("count", failed)
            self.assertIsNone(counts.read_count(raw, 8, failed["count_id"]))
            done = counts.start_count(config, 7, [], self.window, None)
            self.assertEqual((done["status"], done["count"]), ("done", 9))
            self.assertEqual(counts.read_count(raw, 7, failed["count_id"]), failed)
