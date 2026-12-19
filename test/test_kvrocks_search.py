"""Search semantics regression checks without external services."""

import ast
import copy
import logging
import re
import shlex
import time
import unittest
from functools import partial
from types import SimpleNamespace

from redis import Redis

try:
    from .search_test_paths import ROOT
except ImportError:
    from search_test_paths import ROOT

from index_generations import GenerationClient, generation_prefix
from kvrocks import KVrocksIndexer
import requested_history
from requested_search import RequestedMatches
from search_debug import profile_search_page
from search_limit import LimitedIPSearch, split_result_limit
from search_plan import CandidatePlanner
from search_query import compile_query
from search_timestamps import search_timestamps

# pylint: disable=missing-function-docstring,protected-access


class MemoryPipeline:
    """Queue commands without passing through synchronous client methods."""

    def __init__(self, client, transaction):
        self.client = client
        self.transaction = transaction
        self.commands = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.commands.clear()

    def smembers(self, key):
        self.commands.append(("set", key))

    def scard(self, key):
        self.commands.append(("count", key))

    def zscore(self, key, uid):
        self.commands.append(("score", key, uid))

    def get(self, key):
        self.commands.append(("string", key))

    def mget(self, *keys):
        self.commands.append(("strings", *keys))

    def hgetall(self, key):
        self.commands.append(("hash", key))

    def sismember(self, key, uid):
        self.commands.append(("member", key, uid))

    def smismember(self, key, values):
        self.commands.append(("members", key, *values))

    def hmget(self, key, *fields):
        self.commands.append(("fields", key, *fields))

    def execute(self):
        self.client.batches.append((self.transaction, list(self.commands)))
        results = []
        for kind, key, *args in self.commands:
            if kind == "set":
                result = set(self.client.sets.get(key, set()))
            elif kind == "count":
                result = len(self.client.sets.get(key, set()))
            elif kind == "score":
                result = self.client.sorted_sets.get(key, {}).get(args[0])
            elif kind == "hash":
                result = dict(self.client.hashes.get(key, {}))
            elif kind == "member":
                result = args[0] in self.client.sets.get(key, set())
            elif kind == "members":
                result = [value in self.client.sets.get(key, set()) for value in args]
            elif kind == "fields":
                result = [self.client.hashes.get(key, {}).get(name) for name in args]
            elif kind == "strings":
                result = [self.client.strings.get(name) for name in (key, *args)]
            else:
                result = self.client.strings.get(key)
            results.append(result)
        self.commands.clear()
        return results

    @property
    def command_stack(self):
        """Expose redis-py's queued-command shape for diagnostics."""
        names = {
            "set": "SMEMBERS",
            "string": "GET",
            "strings": "MGET",
            "hash": "HGETALL",
            "count": "SCARD",
            "score": "ZSCORE",
            "member": "SISMEMBER",
            "members": "SMISMEMBER",
            "fields": "HMGET",
        }
        return [((names[command[0]], *command[1:]), {}) for command in self.commands]


class MemoryClient:  # pylint: disable=too-many-instance-attributes
    """Minimal deterministic store with observable SCAN/read/pipeline calls."""

    zrevrangebyscore = Redis.zrevrangebyscore

    def __init__(self, sets=None):
        self.sets = sets or {}
        self.strings = {}
        self.hashes = {}
        self.sorted_sets = {}
        self.direct_reads = []
        self.scans = []
        self.batches = []
        self.scan_keys = None

    def pipeline(self, transaction=True):
        return MemoryPipeline(self, transaction)

    def smembers(self, key):
        return self.execute_command("SMEMBERS", key)

    def scard(self, key):
        return self.execute_command("SCARD", key)

    def smismember(self, key, values):
        return self.execute_command("SMISMEMBER", key, *values)

    def zrangebyscore(self, key, minimum, maximum):
        return self.execute_command("ZRANGEBYSCORE", key, minimum, maximum)

    def _reverse_score_range(self, key, maximum, minimum, bounds):
        self.direct_reads.append(("zrev", maximum, minimum, bounds.stop - bounds.start))
        exclusive = str(maximum).startswith("(")
        upper = float(str(maximum).lstrip("("))
        rows = sorted(
            self.sorted_sets.get(key, {}).items(),
            key=lambda row: (row[1], row[0]),
            reverse=True,
        )
        selected = [
            (uid, score)
            for uid, score in rows
            if score >= minimum and (score < upper or score == upper and not exclusive)
        ]
        return selected[bounds]

    def sscan_iter(self, key, count=10):
        self.direct_reads.append(("sscan", key, count))
        return iter(self.sets.get(key, ()))

    def sscan(self, key, cursor=0, count=10):
        members = sorted(self.sscan_iter(key, count=count))
        end = cursor + count
        return (end if end < len(members) else 0), members[cursor:end]

    def execute_command(self, command, key, *args, **options):
        """Same dispatch point used by the real protocol client."""
        if command == "SMEMBERS":
            self.direct_reads.append(key)
            return set(self.sets.get(key, set()))
        if command == "SCARD":
            return len(self.sets.get(key, set()))
        if command == "SMISMEMBER":
            return [value in self.sets.get(key, set()) for value in args]
        if command == "ZRANGEBYSCORE":
            return {
                uid
                for uid, score in self.sorted_sets.get(key, {}).items()
                if float(args[0]) <= score <= float(args[1])
            }
        if command == "ZREVRANGEBYSCORE":
            maximum, minimum, limit, start, num, *modifiers = args
            with_scores = options["withscores"]
            assert limit == "LIMIT" and modifiers == (
                ["WITHSCORES"] if with_scores else []
            )
            page = self._reverse_score_range(
                key, maximum, minimum, slice(start, start + num)
            )
            return page if with_scores else [uid for uid, _ in page]
        if command == "SCAN":
            return 0, self._scan_keys(key, *args)
        raise AssertionError(command)

    def scan_iter(self, match, count=None):
        yield from self.execute_command("SCAN", match, count)[1]

    def _scan_keys(self, match, count):
        self.scans.append((match, count))
        # Our fixtures need '*' and escaped literals, not character classes.
        pattern = ""
        chars = iter(match)
        for char in chars:
            if char == "\\":
                pattern += re.escape(next(chars, ""))
            elif char == "*":
                pattern += ".*"
            else:
                pattern += re.escape(char)
        keys = self.sets if self.scan_keys is None else self.scan_keys
        return [key for key in keys if re.fullmatch(pattern, key)]


def make_indexer(sets=None):
    indexer = KVrocksIndexer.__new__(KVrocksIndexer)
    indexer.r = MemoryClient(sets)
    return indexer


class ManagedMemoryReader(GenerationClient):
    """Record logical reads from a managed generation in the fixture store."""

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def chain(self):
        return [self.generation]

    def pipeline(self, transaction=True):
        return self.raw.pipeline(transaction=transaction)

    def sscan_iter(self, name, match=None, count=100):
        return self.raw.sscan_iter(name, count=count)

    def scan_iter(self, match="*", count=100, *, predicate=None):
        keys = self.raw.scan_iter(match=match, count=count)
        return filter(predicate, keys) if predicate is not None else keys


def managed_reader(indexer):
    """Attach a managed reader to a previously seeded logical index."""
    store = indexer.r
    indexer.r = ManagedMemoryReader(store, "active")
    return store


def sample_indexer():
    return make_indexer(
        {
            "http_server:nginx:edge": {"u1", "u2"},
            "http_server:proxy nginx": {"u2", "u3"},
            "http_server:apache": {"u4"},
            "http_servers:unrelated": {"not-a-uid"},
            "port:443": {"u1", "u3", "u4"},
            "port:80": {"u2"},
            "ip:8.8.8.8": {"u1", "u2"},
            "net:9.9.9.0/24": {"u3"},
            "http_headval:x-powered-by:php/8:release": {"u1", "u2"},
            "http_headval:x-powered-by:proxy php": {"u3"},
            "http_headval:x-other:php/8": {"u4"},
            "http_headval:x*:php": {"u1"},
            "http_headval:xyz:php": {"u4"},
        }
    )


class SearchMatchingTest(unittest.TestCase):
    """Preserve UID matching behavior independently of transport strategy."""

    def test_uid_to_ip_mget_spans_generations_in_input_order(self):
        """Resolve every MGET key, including inherited and tombstoned keys."""
        active = generation_prefix("active")
        parent = generation_prefix("parent")
        store = MemoryClient(
            {
                GenerationClient.owned("active"): {"uid:new", "uid:deleted"},
                GenerationClient.owned("parent"): {"uid:old", "uid:deleted"},
            }
        )
        store.strings = {
            active + "uid:new": "8.8.8.8",
            parent + "uid:old": "8.8.8.8",
            parent + "uid:deleted": "1.1.1.1",
        }
        client = GenerationClient(store, "active")
        client._chain = ["active", "parent"]
        indexer = make_indexer()
        indexer.r = client
        self.assertEqual(
            indexer.get_ip_from_uids(iter(["old", "deleted", "new", "missing"])),
            {"8.8.8.8": ["old", "new"]},
        )
        self.assertEqual(
            store.batches[-1][1],
            [
                (
                    "strings",
                    parent + "uid:old",
                    active + "uid:deleted",
                    active + "uid:new",
                    active + "uid:missing",
                )
            ],
        )

    def test_indexed_suggestions_batch_ownership_and_preserve_order(self):
        """Retain the scan limit, ownership and legacy ordering of tag candidates."""
        active = generation_prefix("active")
        parent = generation_prefix("parent")
        store = MemoryClient(
            {
                active + "tag:product:zulu": {"u1"},
                active + "tag:vendor:nginx": {"u1"},
                parent + "tag:product:zulu": {"u2"},
                parent + "tag:product:obsolete": {"u2"},
                parent + "tag:product:nginx-edge": {"u2"},
                parent + "tag:product:apache": {"u2"},
                GenerationClient.owned("active"): {
                    "tag:product:zulu",
                    "tag:product:obsolete",
                    "tag:vendor:nginx",
                },
                GenerationClient.owned("parent"): {
                    "tag:product:zulu",
                    "tag:product:obsolete",
                    "tag:product:nginx-edge",
                    "tag:product:apache",
                },
            }
        )
        client = GenerationClient(store, "active")
        client._chain = ["active", "parent"]
        indexer = make_indexer()
        indexer.r = client
        expected = [
            "product:zulu",
            "vendor:nginx",
            "product:nginx-edge",
            "product:apache",
        ]
        sequential = [key.removeprefix("tag:") for key in client.scan_iter("tag:*")]
        self.assertEqual(sequential, expected)
        serial_pipelines = len(store.batches)
        store.batches.clear()
        self.assertEqual(indexer.get_indexed_values("tag", limit=3), expected[:3])
        self.assertLess(len(store.batches), serial_pipelines)
        self.assertTrue(
            any(
                command[0] == "members" and len(command) > 3
                for _, commands in store.batches
                for command in commands
            )
        )
        self.assertEqual(
            indexer.get_indexed_values("tag", prefix="product:n"),
            ["product:nginx-edge"],
        )

    def test_legacy_indexed_suggestions_preserve_limit_and_deduplication(self):
        indexer = make_indexer(
            {
                "tag:product:nginx": {"u1"},
                "tag:product:nginx-extra": {"u2"},
                "tag:vendor:nginx": {"u3"},
            }
        )
        indexer.r.scan_keys = [
            "tag:product:nginx",
            "tag:product:nginx",
            "tag:product:nginx-extra",
            "tag:vendor:nginx",
        ]
        self.assertEqual(
            indexer.get_indexed_values(" TAG ", prefix="PRODUCT:", limit=2),
            ["product:nginx", "product:nginx-extra"],
        )
        self.assertEqual(indexer.r.scans, [("tag:product:*", 2)])

    def test_ptr_patterns_preserve_legacy_and_managed_visibility(self):
        active = generation_prefix("active")
        parent = generation_prefix("parent")
        primary = "ptr:mx.example.org"
        inherited = "ptr:service.mx.example.org"
        tombstone = "ptr:mx.old.example.org"
        other = "ptr:unrelated.example.org"
        indexer = make_indexer(
            {
                primary: {"current"},
                inherited: {"inherited"},
                tombstone: {"old"},
                other: {"other"},
            }
        )
        self.assertEqual(indexer.get_ptr_uids("ptr.bg", "mx"), {"current", "old"})
        self.assertEqual(
            indexer.get_ptr_uids("ptr.lk", "mx"), {"current", "inherited", "old"}
        )

        store = MemoryClient(
            {
                active + primary: {"current"},
                parent + primary: {"superseded"},
                parent + inherited: {"inherited"},
                parent + tombstone: {"old"},
                parent + other: {"other"},
                GenerationClient.owned("active"): {primary, tombstone},
                GenerationClient.owned("parent"): {
                    primary,
                    inherited,
                    tombstone,
                    other,
                },
            }
        )
        client = GenerationClient(store, "active")
        client._chain = ["active", "parent"]
        indexer.r = client
        self.assertEqual(indexer.get_ptr_uids("ptr.bg", "mx"), {"current"})
        self.assertEqual(indexer.get_ptr_uids("ptr.lk", "mx"), {"current", "inherited"})
        ownership_checks = {
            key
            for _, commands in store.batches
            for command, _, *keys in commands
            if command in {"member", "members"}
            for key in keys
        }
        self.assertIn(inherited, ownership_checks)
        self.assertNotIn(other, ownership_checks)

    def test_duplicate_scan_keys_missing_sets_and_no_matches(self):
        indexer = sample_indexer()
        indexer.r.scan_keys = [
            "http_server:nginx:edge",
            "http_server:nginx:edge",
            "http_server:nginx:missing",
        ]
        self.assertEqual(
            set(indexer.get_uids_by_criteria({"http_server.bg": ["nginx"]})),
            {"u1", "u2"},
        )
        empty = make_indexer({"http_server:apache": {"u1"}})
        self.assertEqual(
            empty.get_uids_by_criteria_scoped({"http_server.bg": ["nginx"]}, {"u1"}), []
        )
        self.assertEqual(empty.r.batches, [])
        self.assertEqual(empty.r.direct_reads, [])

    def test_modifier_aliases_and_exact_matches(self):
        cases = [
            ("like", "nginx", {"u1", "u2", "u3"}),
            ("lk", "nginx", {"u1", "u2", "u3"}),
            ("begin", "nginx", {"u1", "u2"}),
            ("bg", "nginx", {"u1", "u2"}),
            ("lk", ":edge", {"u1", "u2"}),
            ("bg", ":edge", set()),
            ("lk", "missing", set()),
            ("", "nginx:edge", {"u1", "u2"}),
            ("not", "nginx:edge", set()),
            ("nt", "nginx:edge", set()),
        ]
        for suffix, value, expected in cases:
            criteria = {"http_server" + (f".{suffix}" if suffix else ""): [value]}
            with self.subTest(criteria=criteria):
                indexer = sample_indexer()
                self.assertEqual(set(indexer.get_uids_by_criteria(criteria)), expected)
                self.assertEqual(
                    set(indexer.get_uids_by_criteria_scoped(criteria, {"u2", "u4"})),
                    expected & {"u2", "u4"},
                )

    def test_prefix_scan_keeps_literal_values_and_scoped_matches(self):
        value = "aem ?[x]*\\"
        prefix = f"http_title:{value}"
        criteria = {"http_title.bg": [value]}
        keys = {
            prefix: {"exact"},
            prefix + " portal:fr": {"suffix"},
            f"http_title:custom {value}": {"contains-only"},
            "http_title:aem axxx": {"glob-only"},
        }
        for scope, expected in (
            (None, {"exact", "suffix"}),
            ({"suffix", "contains-only", "glob-only"}, {"suffix"}),
        ):
            with self.subTest(scope=scope):
                indexer = make_indexer(keys)
                result = (
                    indexer.get_uids_by_criteria(criteria)
                    if scope is None
                    else indexer.get_uids_by_criteria_scoped(criteria, scope)
                )
                self.assertEqual(set(result), expected)
                self.assertEqual(
                    [pattern for pattern, _ in indexer.r.scans],
                    [r"http_title:aem \?\[x\]\*\\*"],
                )

    def test_nested_prefixes_require_the_same_uid(self):
        keys = {
            "http_title:aem sign in": {"short", "both"},
            "http_title:aem sign in admin": {"long", "both"},
            "http_title:welcome to aem sign in admin": {"other"},
            "port:443": {"short", "both", "other"},
        }
        for criteria, expected in (
            (
                {"http_title.begin": ["aem sign in", "aem sign in admin"]},
                {"long", "both"},
            ),
            ({"http_title.bg": ["aem sign in admin"], "port": ["443"]}, {"both"}),
            ({"http_title.bg": ["aem sign in", "welcome"]}, set()),
        ):
            with self.subTest(criteria=criteria):
                indexer = make_indexer(keys)
                self.assertEqual(set(indexer.get_uids_by_criteria(criteria)), expected)
                self.assertEqual(
                    set(
                        indexer.get_uids_by_criteria_scoped(criteria, {"both", "other"})
                    ),
                    expected & {"both", "other"},
                )

    def test_scoped_substring_reads_only_known_values_and_verifies_membership(self):
        cases = (
            ("http_title", "sign ?in", "welcome: sign ?in (admin)"),
            ("http_server", "nginx", "custom nginx/2"),
            ("banner", "smtp", "220 testing SMTP".lower()),
        )
        for field, needle, value in cases:
            with self.subTest(field=field):
                indexer = make_indexer(
                    {
                        f"{field}:{value}": {"present", "outside"},
                        f"{field}s:present": {value},
                        f"{field}s:unrelated": {"unrelated"},
                    }
                )
                store = managed_reader(indexer)
                scope = {"present", "unrelated", "empty"}
                store.strings.update({f"coverage:{uid}": "profile" for uid in scope})
                criteria = {f"{field}.like": [needle]}
                self.assertEqual(
                    set(indexer.get_uids_by_criteria_scoped(criteria, scope)),
                    {"present"},
                )
                self.assertEqual(store.scans, [])
                self.assertEqual(
                    store.batches[-1][1], [("member", f"{field}:{value}", "present")]
                )

    def test_scoped_substring_falls_back_when_coverage_or_membership_is_uncertain(self):
        for condition, expected in (
            ("no coverage", {"legacy"}),
            ("stale per-UID value", {"legacy"}),
            ("large scope", {"legacy"}),
            ("unsupported field", {"legacy"}),
        ):
            with self.subTest(condition=condition):
                field = (
                    "http_etag" if condition == "unsupported field" else "http_title"
                )
                indexer = make_indexer(
                    {
                        f"{field}:welcome aem": {"legacy"},
                        f"{field}s:legacy": {"old aem"},
                    }
                )
                store = managed_reader(indexer)
                scope = {"legacy"}
                if condition != "no coverage":
                    store.strings["coverage:legacy"] = "profile"
                if condition == "large scope":
                    scope.update(
                        f"uid{n}" for n in range(indexer.SCOPED_SUBSTRING_LIMIT)
                    )
                result = indexer.get_uids_by_criteria_scoped(
                    {f"{field}.lk": ["aem"]}, scope
                )
                self.assertEqual(set(result), expected)
                self.assertEqual(
                    [pattern for pattern, _ in store.scans], [f"{field}:*"]
                )
                if condition in {"large scope", "unsupported field"}:
                    # The forward fallback may batch membership checks, but
                    # must not consult untrusted per-UID values or coverage.
                    self.assertEqual(
                        {cmd[1] for _, batch in store.batches for cmd in batch},
                        {f"{field}:welcome aem"},
                    )

    def test_repeated_values_multifield_and_inputs_unchanged(self):
        indexer = sample_indexer()
        criteria = {"http_server.lk": ["nginx", "proxy"], "port": ["443"]}
        original = copy.deepcopy(criteria)
        scope = {"u1", "u2", "u3", "u4"}
        self.assertEqual(set(indexer.get_uids_by_criteria(criteria)), {"u3"})
        self.assertEqual(
            set(indexer.get_uids_by_criteria_scoped(criteria, scope)), {"u3"}
        )
        self.assertEqual(criteria, original)
        self.assertEqual(scope, {"u1", "u2", "u3", "u4"})
        self.assertEqual(indexer.get_uids_by_criteria_scoped(criteria, set()), [])
        self.assertEqual(indexer.get_uids_by_criteria_scoped(criteria, {"absent"}), [])
        self.assertEqual(indexer.get_uids_by_criteria({}), [])
        self.assertEqual(indexer.get_uids_by_criteria_scoped({}, scope), [])

    def test_address_seed_and_engine_filter_keep_the_same_scope(self):
        """Union addresses, then apply indexed terms and the implicit Nmap filter."""
        indexer = make_indexer(
            {
                "ip:192.0.2.1": {"masscan"},
                "net:198.51.100.0/24": {"nmap", "off-port"},
                "engine:masscan": {"masscan"},
                "port:443": {"masscan", "nmap", "outside"},
            }
        )
        criteria = {
            "ip": "192.0.2.1",
            "net": ["198.51.100.0/24"],
            "port": "443",
            "engine": "nmap",
        }
        self.assertEqual(set(indexer.get_uids_by_criteria(criteria)), {"nmap"})
        self.assertEqual(
            set(indexer.get_uids_by_criteria_scoped(criteria, {"nmap", "outside"})),
            {"nmap"},
        )
        indexer.r.direct_reads.clear()
        indexer.r.scans.clear()
        empty_address = {"ip": "192.0.2.2", "port.bg": "44"}
        self.assertEqual(
            indexer.get_uids_by_criteria_scoped(empty_address, {"nmap"}), []
        )
        self.assertEqual(indexer.r.direct_reads, ["ip:192.0.2.2"])
        self.assertEqual(indexer.r.scans, [])

    def test_ip_network_union_and_narrow_network_filter(self):
        indexer = sample_indexer()
        criteria = {
            "ip": ["8.8.8.8"],
            "net": ["9.9.9.0/24"],
            "http_server.lk": ["nginx"],
        }
        self.assertEqual(
            set(indexer.get_uids_by_criteria(criteria)), {"u1", "u2", "u3"}
        )
        self.assertEqual(
            set(indexer.get_uids_by_criteria_scoped(criteria, {"u2", "u3"})),
            {"u2", "u3"},
        )
        indexer.r.strings["uid:u3"] = "9.9.9.1"
        self.assertEqual(
            set(indexer.get_uids_by_criteria({"net": ["9.9.9.1/32"]})), {"u3"}
        )
        self.assertEqual(indexer.get_uids_by_criteria({"net": ["9.9.9.2/32"]}), [])

    def test_headers_exact_name_normalization_and_colons(self):
        indexer = sample_indexer()
        for suffix, expected in (("lk", {"u1", "u2", "u3"}), ("bg", {"u1", "u2"})):
            self.assertEqual(
                indexer._get_uids_for_http_headval("X-Powered-By:PHP", suffix), expected
            )
            self.assertEqual(
                indexer._get_uids_for_http_headval(
                    "x-powered-by:php", suffix, {"u2", "u4"}
                ),
                {"u2"},
            )
        self.assertEqual(
            indexer._get_uids_for_http_headval("x-powered-by:php/8:release"),
            {"u1", "u2"},
        )
        self.assertEqual(indexer._get_uids_for_http_headval("x*:php", "bg"), {"u1"})
        self.assertIn(
            r"http_headval:x\*:php*", [pattern for pattern, _ in indexer.r.scans]
        )
        for raw in ("missing", ":php", "x:", "bad name:php", "x" * 129 + ":php"):
            self.assertEqual(indexer._get_uids_for_http_headval(raw, "lk"), set())
        self.assertEqual(indexer._get_uids_for_http_headval("x:php", "not"), set())
        criteria = {"http_headval.lk": ["x-powered-by:php", "x-powered-by:release"]}
        self.assertEqual(set(indexer.get_uids_by_criteria(criteria)), {"u1", "u2"})
        self.assertEqual(
            set(indexer.get_uids_by_criteria_scoped(criteria, {"u2"})), {"u2"}
        )


class SearchTimestampTest(unittest.TestCase):
    """Read only selected history while preserving IP membership and normalization."""

    def test_scope_avoids_unrelated_document_reads(self):
        history = {f"old{number}" for number in range(1000)}
        history.update({"match1", "match2"})
        indexer = make_indexer({"ip:8.8.8.8": history})
        indexer.r.hashes.update(
            {
                "doc:match1": {"first_seen": 100, "last_seen": 200},
                "doc:match2": {"first_seen": 150, "last_seen": 300},
            }
        )
        scope = ["match2", "match1", "match1", "not-in-ip"]
        result = indexer.get_timestamp_for_ip("8.8.8.8", scoped_uids=scope)
        self.assertEqual(
            result,
            {
                "match1": {"first_seen": 100, "last_seen": 200},
                "match2": {"first_seen": 150, "last_seen": 300},
                "min_seen": 100,
                "max_seen": 300,
            },
        )
        self.assertEqual(indexer.r.direct_reads, ["ip:8.8.8.8"])
        self.assertEqual(len(indexer.r.batches), 1)
        transaction, commands = indexer.r.batches[0]
        self.assertTrue(transaction)
        self.assertEqual(
            set(commands), {("hash", "doc:match1"), ("hash", "doc:match2")}
        )
        self.assertEqual(len(commands), 2)
        self.assertEqual(scope, ["match2", "match1", "match1", "not-in-ip"])
        self.assertEqual(indexer.r.sets["ip:8.8.8.8"], history)

    def test_no_scope_keeps_full_history_and_empty_scope_does_not_fall_back(self):
        indexer = make_indexer({"ip:8.8.8.8": {"old", "recent"}})
        indexer.r.hashes.update(
            {
                "doc:old": {"first_seen": 10, "last_seen": 100},
                "doc:recent": {"first_seen": 200, "last_seen": 300},
            }
        )
        full = {
            "old": {"first_seen": 10, "last_seen": 100},
            "recent": {"first_seen": 200, "last_seen": 300},
            "min_seen": 10,
            "max_seen": 300,
        }
        self.assertEqual(indexer.get_timestamp_for_ip("8.8.8.8"), full)
        self.assertEqual(indexer.get_timestamp_for_ip("8.8.8.8", None), full)
        for scope in ([], set(), {"not-in-ip"}):
            with self.subTest(scope=scope):
                self.assertEqual(
                    indexer.get_timestamp_for_ip("8.8.8.8", scope),
                    {"min_seen": None, "max_seen": None},
                )
                self.assertEqual(indexer.r.batches[-1], (True, []))
        self.assertEqual(
            indexer.get_timestamp_for_ip("missing-ip", {"recent"}),
            {"min_seen": None, "max_seen": None},
        )

    def test_missing_and_malformed_metadata_keep_normalized_timestamp_values(self):
        cases = {
            "missing": ({}, None, None),
            "invalid": ({"first_seen": "invalid", "last_seen": -1}, None, None),
            "first": ({"first_seen": "100"}, 100, 100),
            "last": ({"last_seen": "200"}, 200, 200),
            "reversed": ({"first_seen": 300, "last_seen": 100}, 100, 300),
            "formats": (
                {"first_seen": "2026-01-01T00:00:00Z", "last_seen": 1767225601000},
                1767225600,
                1767225601,
            ),
        }
        indexer = make_indexer({"ip:8.8.8.8": set(cases)})
        indexer.r.hashes = {
            f"doc:{uid}": data for uid, (data, _, _) in cases.items() if data
        }
        for uid, (_, first, last) in cases.items():
            with self.subTest(uid=uid):
                self.assertEqual(
                    indexer.get_timestamp_for_ip("8.8.8.8", {uid}),
                    {
                        uid: {"first_seen": first, "last_seen": last},
                        "min_seen": first,
                        "max_seen": last,
                    },
                )


def isolated_search_view(indexer):
    """Load actual pure view methods without booting Flask, DBs or scheduler."""
    tree = ast.parse((ROOT / "webapp/app/views.py").read_text())
    view = next(
        node
        for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "KVSearchView"
    )
    names = {
        "search_keywords",
        "parse_query_group",
        "_parse_query_group_with_not",
        "parse_query",
        "parse_search_query",
        "_parse_http_headval_term",
        "_get_matching_uids",
        "execute_search",
        "execute_search_page",
        "_build_timestamp_array",
        "_build_requested_hostname_array",
    }
    view.bases = []
    view.decorator_list = []
    view.body = [
        node
        for node in view.body
        if isinstance(node, ast.FunctionDef) and node.name in names
    ]
    module = ast.fix_missing_locations(ast.Module(body=[view], type_ignores=[]))
    namespace = {
        "RequestedMatches": RequestedMatches,
        "requested_history": requested_history,
        "time": time,
        "shlex": shlex,
        "profile_search_page": profile_search_page,
        "prioritized_search": lambda function: function,
        "compile_query": compile_query,
        "partial": partial,
        "CandidatePlanner": CandidatePlanner,
        "split_result_limit": split_result_limit,
        "LimitedIPSearch": LimitedIPSearch,
        "search_timestamps": search_timestamps,
        "logger": logging.getLogger(__name__),
        "KVrocksIndexer": lambda *_args: indexer,
        "db": SimpleNamespace(
            app=SimpleNamespace(config={"KVROCKS_HOST": "unused", "KVROCKS_PORT": 0})
        ),
        "lowercase_dict": lambda data: {
            key.lower(): [value.lower() for value in values]
            for key, values in data.items()
        },
        "is_valid_http_header_name": lambda name: bool(
            re.fullmatch(r"[a-z0-9-]+", name)
        ),
    }
    namespace["KVrocksIndexer"].normalize_timestamp = KVrocksIndexer.normalize_timestamp
    # Execute only selected repository methods, avoiding application startup.
    # pylint: disable=exec-used
    exec(
        compile(module, "<isolated KVSearchView>", "exec"), namespace
    )  # pylint: disable=exec-used
    result = namespace["KVSearchView"]()
    result.SINCE_PREFIX = "since:"
    result.SEARCH_PAGE_LIMIT = 100
    result.SEARCH_WINDOW_SECONDS = 86400
    result._resolve_time_range = lambda start, end, **_kwargs: (
        {"from_ts": start, "to_ts": end},
        True,
        None,
    )
    return result


if __name__ == "__main__":
    unittest.main()
