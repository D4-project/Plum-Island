"""Unique tagged endpoints, bounded history and atomic charts."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from test.test_kvrocks_search import make_indexer

from app.utils import detection_stats as stats
from plum_settings.registry import SETTINGS, SettingsError, parse_value

# pylint: disable=protected-access


class DetectionStatsTest(unittest.TestCase):
    """Use the production reducer and Redis command shapes with isolated fixtures."""

    def test_ten_most_frequent_servers_and_other(self):
        counts = stats.DetectionCounts({})
        for rank in range(1, 13):
            product = f"server-{rank}"
            tags = ["type:webserver", f"product:{product}"]
            for host in range(1, 14 - rank):
                counts.observe((8000 + rank, f"192.0.2.{host}"), tags, {product: tags})
        chart = counts.snapshot(3_000_000, 0)["web"]
        rows = [(row["label"], row["count"]) for row in chart["slices"]]
        self.assertEqual(
            rows,
            [(f"server-{rank}", 13 - rank) for rank in range(1, 11)] + [("Other", 3)],
        )
        self.assertEqual(chart["total"], 78)

    def test_webmail_prefilter_counts_identified_ports_once(self):
        """Only tagged webmail UIDs enter the nightly chart; OWA aliases merge."""
        now = 4_000_000
        client = make_indexer(
            {
                "tag:type:webmail": {"new-unknown", "roundcube", "owa", "expired"},
                "tag:product:mdaemon-webmail": {"mdaemon"},
            }
        ).r
        client.sorted_sets["last_seen_index"] = {
            "new-unknown": now,
            "roundcube": now - 1,
            "owa": now - 2,
            "expired": now - stats.WINDOW - 1,
            "mdaemon": now - 3,
            "untagged": now,
        }
        for uid, port in (
            ("new-unknown", 443), ("roundcube", 443), ("owa", 8443),
            ("expired", 9443), ("untagged", 10443),
            ("mdaemon", 11443),
        ):
            client.strings[f"uid:{uid}"] = "192.0.2.1"
            client.strings[f"scan_port:{uid}"] = json.dumps(
                {"protocol": "tcp", "open_tcp_port": port}
            )
        client.strings["contributions:roundcube"] = json.dumps(
            {"roundcube": ["type:webmail", "product:roundcube"]}
        )
        client.strings["contributions:owa"] = json.dumps(
            {"owa": ["type:webmail", "product:owa", "product:outlook"]}
        )
        client.strings["contributions:mdaemon"] = json.dumps(
            {"mdaemon": ["proto:http", "product:mdaemon-webmail"]}
        )
        raw = Mock()
        raw.get.side_effect = {
            stats.ACTIVE: "current",
            stats.CONTROL + "desired": json.dumps({"rules": {
                "roundcube": {"tags": ["type:webmail", "product:roundcube"]},
                "owa": {"tags": ["type:webmail", "product:owa", "product:outlook"]},
                "mdaemon": {"tags": ["proto:http", "product:mdaemon-webmail"]},
            }}),
        }.get
        with TemporaryDirectory() as work, patch.object(
            stats, "GenerationClient", return_value=client
        ), patch.object(stats, "_foreground_busy", return_value=False), patch.object(
            stats, "_history_pages", return_value=iter(())
        ), patch.object(stats.time, "time", return_value=now):
            stats.refresh_snapshot(raw, Path(work), lambda: False)
            chart = stats.read_snapshot(Path(work))["webmail"]
        self.assertEqual(chart["total"], 3)
        self.assertEqual(
            {row["label"]: row["count"] for row in chart["slices"]},
            {"MDaemon": 1, "OWA": 1, "Roundcube": 1},
        )
        self.assertIn(("sscan", "tag:type:webmail", stats.BATCH), client.direct_reads)
        self.assertIn(
            ("sscan", "tag:product:mdaemon-webmail", stats.BATCH), client.direct_reads
        )
        self.assertFalse(any(
            "uid:untagged" in command or "uid:expired" in command
            for _, commands in client.batches for command in commands
        ))

    def test_historical_webmail_tags_without_contributions(self):
        """The indexed type and product still classify an old TCP capture."""
        client = make_indexer({
            "tag:type:webmail": {"old"},
            "tags:old": {"type:webmail", "product:roundcube"},
        }).r
        client.strings["uid:old"] = "2001:db8::1"
        client.strings["scan_port:old"] = json.dumps({
            "protocol": "tcp", "open_tcp_port": 443,
        })
        counts = stats.DetectionCounts({
            "roundcube": {"tags": ["type:webmail", "product:roundcube"]}
        })
        self.assertEqual(
            stats._add_page(counts, client, ["old"], webmail_only=True), 0
        )
        self.assertEqual(counts.webmail, {(443, "2001:db8::1"): "Roundcube"})
        self.assertEqual(counts.web, {})

    def test_roundcube_aliases_count_once_and_distinct_webmail_stays_ambiguous(self):
        """A versioned skin identifies the same webmail as its base fingerprint."""
        counts = stats.DetectionCounts({})
        tags = [
            "type:webmail",
            "product:roundcube",
            "product:roundcube-webmail",
            "product:roundcube-webmail-1-4-0-elastic-skin",
        ]
        counts.observe((443, "192.0.2.1"), set(tags), {"roundcube": tags})
        rainloop = ["type:webmail", "product:rainloop"]
        counts.observe(
            (8443, "192.0.2.1"),
            set(tags + rainloop),
            {"roundcube": tags, "rainloop": rainloop},
        )
        rows = counts.snapshot(3_000_000, 0)["webmail"]["slices"]
        self.assertEqual(
            [(r["label"], r["count"]) for r in rows], [("Roundcube", 1), ("Other", 1)]
        )

    def test_existing_snapshot_shows_current_labels_and_omits_empty_other(self):
        counts = stats.DetectionCounts({})
        counts.observe((443, "192.0.2.1"), {"proto:tls"}, {})
        current = counts.snapshot(3_000_000, 0)
        with TemporaryDirectory() as work:
            path = Path(work)
            old = counts.snapshot(3_000_000, 0)
            old["tls"]["slices"][0]["label"] = "TLS only"
            old["tls"]["slices"][1]["label"] = "PQC ready"
            for key in ("web", "webmail"):
                old[key]["slices"].append({"label": "Other", "count": 0})
            stats.publish_snapshot(path, stats.CACHE_FILE, old)
            self.assertEqual(stats.read_snapshot(path), current)

    def test_latest_informative_observation_per_chart(self):
        """Snapshots deduplicate endpoints and keep web and TLS evidence independent."""
        rules = {
            "a": {"tags": ["type:webserver", "product:httpd"]},
            "n": {"tags": ["type:webserver", "product:nginx"]},
            "w": {"tags": ["type:cms", "product:wordpress"]},
        }
        counts = stats.DetectionCounts(rules)
        endpoint = (8443, "2001:db8::1")
        counts.observe(endpoint, {"proto:tls", "proto:http"}, {})
        counts.observe(
            endpoint,
            {"type:webserver", "product:nginx", "product:wordpress"},
            {"n": rules["n"]["tags"], "w": rules["w"]["tags"]},
        )
        counts.observe(
            endpoint,
            {"type:webserver", "product:httpd", "proto:pqc_ready"},
            {"a": rules["a"]["tags"]},
        )
        counts.observe((22, "192.0.2.1"), {"proto:ssh"}, {})
        counts.observe(
            (80, "192.0.2.1"),
            {"proto:http", "product:wordpress"},
            {"w": rules["w"]["tags"]},
        )
        counts.observe((8443, "192.0.2.1"), {"proto:tls"}, {})
        counts.observe((443, "192.0.2.1"), {"proto:pqc_ready"}, {})
        result = counts.snapshot(3_000_000, 0)
        self.assertEqual(result["web"]["total"], 2)
        self.assertEqual(
            [(r["label"], r["count"]) for r in result["web"]["slices"]],
            [("nginx", 1), ("Other", 1)],
        )
        self.assertEqual([r["count"] for r in result["tls"]["slices"]], [1, 2])

    def test_legacy_and_compact_observations(self):
        """Count tag membership, even on old scans, and never infer it from raw audit fields."""
        client = make_indexer(
            {
                "tag:proto:tls": {"legacy", "closed", "archived", "multi"},
                "tag:proto:pqc_ready": {"archived"},
                "tag:type:webserver": {"archived"},
                "tags:archived": {"type:webserver", "product:nginx"},
                "port_protocols:archived": {"tcp/8443"},
                "port_protocols:multi": {"tcp/80", "tcp/443"},
            }
        ).r
        uids = ["legacy", "audit-only", "closed", "archived", "multi"]
        for uid in uids:
            client.strings[f"uid:{uid}"] = "192.0.2.1"
        client.strings["scan_port:legacy"] = json.dumps(
            {
                "protocol": "tcp",
                "open_tcp_port": 443,
                "pqc": "confirmed",
            }
        )
        client.strings["scan_port:audit-only"] = "irrelevant data must never be loaded"
        client.strings["scan_port:closed"] = json.dumps(
            {
                "protocol": "tcp",
                "port": 22,
                "open": False,
            }
        )
        counts = stats.DetectionCounts(
            {"n": {"tags": ["type:webserver", "product:nginx"]}}
        )
        self.assertEqual(stats._add_page(counts, client, uids), 1)
        self.assertEqual(
            counts.tls, {(443, "192.0.2.1"): False, (8443, "192.0.2.1"): True}
        )
        self.assertEqual(counts.web, {(8443, "192.0.2.1"): "nginx"})

    def test_web_products_from_indexed_observations_with_partial_port_tags(self):
        """Recover product evidence on single TCP ports across rule revisions."""
        uids = ["new-http", "nginx", "apache", "historical", "ambiguous", "cms"]
        client = make_indexer(
            {
                "tag:proto:http": set(uids),
                "tag:type:webserver": {"nginx", "ambiguous"},
                "tags:apache": {"proto:http", "product:httpd", "product:wordpress"},
                "tags:cms": {"proto:http", "product:wordpress"},
            }
        ).r
        cms = ["type:cms", "product:wordpress"]
        for uid, port in zip(uids, [443, 443, 80, 8080, 8000, 8888]):
            client.strings[f"uid:{uid}"] = "192.0.2.10"
            client.strings[f"scan_port:{uid}"] = json.dumps(
                {"protocol": "tcp", "open_tcp_port": port, "tags": []}
            )
        client.strings["contributions:nginx"] = json.dumps(
            {"old-nginx-id": ["type:webserver", "product:nginx"], "cms": cms}
        )
        client.strings["contributions:historical"] = json.dumps(
            {"apache-id": ["proto:http", "product:httpd"]}
        )
        client.strings["contributions:ambiguous"] = json.dumps(
            {
                "a": ["type:webserver", "product:nginx"],
                "b": ["type:webserver", "product:httpd"],
            }
        )
        counts = stats.DetectionCounts(
            {
                "apache-id": {"tags": ["type:webserver", "product:httpd"]},
                "default-page": {"tags": ["proto:http", "product:httpd"]},
                "cms": {"tags": cms},
            }
        )
        self.assertEqual(stats._add_page(counts, client, uids), 0)
        chart = counts.snapshot(3_000_000, 0)["web"]
        self.assertEqual(chart["total"], 5)
        self.assertEqual(
            {row["label"]: row["count"] for row in chart["slices"]},
            {"Apache HTTP Server": 2, "nginx": 1, "Other": 2},
        )

    def test_long_legacy_products_keep_separate_counts_and_short_cached_labels(self):
        """Both fresh and pre-upgrade snapshots supply the same labels to HTML and CSV."""
        prefix = "example-web-server-family"
        products = [prefix + "-primary", prefix + "-secondary", prefix]
        rules = {
            name: {"tags": ["type:webserver", f"product:{name}"]} for name in products
        }
        counts = stats.DetectionCounts(rules)
        for port, name in enumerate([products[0], *products], 80):
            tags = rules[name]["tags"]
            counts.observe((port, "192.0.2.1"), set(tags), {name: tags})
        snapshot = counts.snapshot(4_000_000, 0)
        chart = snapshot["web"]
        rows = [(row["label"], row["count"]) for row in chart["slices"]]
        self.assertEqual(
            rows,
            [
                (prefix[:24] + "…", 2),
                (prefix, 1),
                (prefix[:23] + "…2", 1),
            ],
        )
        self.assertEqual(chart["total"], 4)
        with TemporaryDirectory() as work:
            path = Path(work)
            stats.publish_snapshot(path, stats.CACHE_FILE, snapshot)
            self.assertEqual(stats.read_snapshot(path), snapshot)
            chart["slices"][0]["label"] = products[0]
            chart["slices"][2]["label"] = products[1]
            stats.publish_snapshot(path, stats.CACHE_FILE, snapshot)
            restored = stats.read_snapshot(path)["web"]
            self.assertEqual(
                [(row["label"], row["count"]) for row in restored["slices"]], rows
            )

    def test_committed_taxonomy_can_classify_an_already_observed_product(self):
        """A taxonomy update need not retag an HTTP port to classify its known product."""
        client = make_indexer(
            {
                "tag:proto:http": {"old"},
                "port_protocols:old": {"tcp/80"},
                "tags:old": {"proto:http", "product:nginx"},
            }
        ).r
        client.strings["uid:old"] = "192.0.2.1"
        published = {"rules": {"n": {"tags": ["proto:http", "product:nginx"]}}}
        desired = {"rules": {"n": {"tags": ["type:webserver", "product:nginx"]}}}
        raw = Mock()
        raw.get.side_effect = {
            stats.ACTIVE: "previous",
            stats.CONTROL + "published": json.dumps(published),
            stats.CONTROL + "desired": json.dumps(desired),
        }.get
        with TemporaryDirectory() as work, patch.object(
            stats, "GenerationClient", return_value=client
        ), patch.object(stats, "_foreground_busy", return_value=False), patch.object(
            stats, "_history_pages", return_value=iter([["old"]])
        ):
            stats.refresh_snapshot(raw, Path(work), lambda: False)
            web = stats.read_snapshot(Path(work))["web"]
        self.assertEqual(web["total"], 1)
        self.assertEqual(
            [(r["label"], r["count"]) for r in web["slices"]],
            [("nginx", 1)],
        )

    def test_each_open_tcp_port_counts_once_per_ip(self):
        """Duplicate observations across engines and pages share the same port/IP."""
        client = make_indexer(
            {
                "tag:proto:http": {
                    "new",
                    "older",
                    "other-port",
                    "other-ip",
                    "out-of-scope",
                },
                "tag:proto:tls": {"new", "other-port", "other-ip", "out-of-scope"},
                "tag:proto:pqc_ready": {"older"},
            }
        ).r
        counts = stats.DetectionCounts({})
        observations = [
            ("new", "2001:db8::1", 443, "tcp"),
            ("older", "2001:0db8:0:0:0:0:0:1", 443, "tcp"),
            ("other-port", "2001:db8::1", 8443, "tcp"),
            ("other-ip", "192.0.2.1", 443, "tcp"),
            ("out-of-scope", "192.0.2.2", 53, "udp"),
        ]
        for uid, address, number, protocol in observations:
            client.strings[f"uid:{uid}"] = address
            client.strings[f"scan_port:{uid}"] = json.dumps(
                {
                    "protocol": protocol,
                    "open": True,
                    "port": number,
                    "tags": ["proto:http", "proto:tls"],
                }
            )
            stats._add_page(counts, client, [uid])
        expected = {(443, "2001:db8::1"), (8443, "2001:db8::1"), (443, "192.0.2.1")}
        self.assertEqual(set(counts.web), expected)
        self.assertEqual(set(counts.tls), expected)
        self.assertTrue(counts.tls[(443, "2001:db8::1")])

    def test_unrelated_window_skips_port_and_ip_reads(self):
        """One tag membership pipeline answers an empty batch."""
        client = make_indexer({}).r
        counts = stats.DetectionCounts({})
        self.assertEqual(stats._add_page(counts, client, ["unrelated"]), 0)
        self.assertEqual(len(client.batches), 1)
        self.assertTrue(
            all(command[0] == "members" for command in client.batches[0][1])
        )

    def test_expired_pqc_tag_does_not_mark_a_current_tls_endpoint(self):
        """Apply the time window before deduplicating the same port/IP across scans."""
        now = 4_000_000
        client = make_indexer(
            {
                "tag:proto:tls": {"today", "repeat", "another-port"},
                "tag:proto:pqc_ready": {"expired", "another-port"},
            }
        ).r
        client.sorted_sets["last_seen_index"] = {
            "today": now,
            "repeat": now - 1,
            "another-port": now - stats.WINDOW,
            "expired": now - stats.WINDOW - 1,
        }
        for uid in client.sorted_sets["last_seen_index"]:
            port = 8443 if uid == "another-port" else 443
            client.strings[f"uid:{uid}"] = "192.0.2.1"
            client.strings[f"scan_port:{uid}"] = json.dumps(
                {"protocol": "tcp", "open_tcp_port": port}
            )
        counts = stats.DetectionCounts({})
        with patch.object(stats, "BATCH", 1):
            for batch in stats._history_pages(client, now):
                stats._add_page(counts, client, batch)
        self.assertEqual(
            counts.tls, {(443, "192.0.2.1"): False, (8443, "192.0.2.1"): True}
        )
        self.assertEqual(counts.snapshot(now, 0)["tls"]["total"], 2)

    def test_tied_pages_and_rolling_window(self):
        """Stop at precisely 30 days even when the last-seen timestamp spans pages."""
        now = 4_000_000
        client = make_indexer({}).r
        client.sorted_sets["last_seen_index"] = {
            "outside": now - stats.WINDOW - 1,
            "boundary": now - stats.WINDOW,
            "future": now + 1,
            **{f"uid{i}": now for i in range(7)},
        }
        with patch.object(stats, "BATCH", 3):
            uids = [uid for batch in stats._history_pages(client, now) for uid in batch]
        self.assertEqual(len(uids), 8)
        self.assertEqual(set(uids), {f"uid{i}" for i in range(7)} | {"boundary"})

    def test_snapshot_survives_failure_and_restart(self):
        """Only a complete successful run replaces the visible snapshot."""
        with TemporaryDirectory() as work:
            directory = Path(work)
            self.assertIsNone(stats.read_snapshot(directory))
            raw = Mock()
            raw.get.return_value = None
            with patch.object(
                stats, "_foreground_busy", return_value=False
            ), patch.object(stats, "_history_pages", return_value=iter([])), patch.object(
                stats, "_webmail_history", return_value=[]
            ):
                stats.refresh_snapshot(raw, directory, lambda: False)
            previous = stats.read_snapshot(directory)
            self.assertEqual(previous["tls"]["total"], 0)
            with patch.object(
                stats, "_foreground_busy", side_effect=TimeoutError
            ), self.assertRaises(TimeoutError):
                stats.refresh_snapshot(raw, directory, lambda: False)
            self.assertEqual(stats.read_snapshot(directory), previous)

    def test_schedule_accepts_only_a_utc_clock_time(self):
        """The settings field accepts valid HH:MM and rejects invalid cron values."""
        field = SETTINGS["STATS_REFRESH_TIME"]
        for valid in ("00:00", "02:37", "23:59"):
            self.assertEqual(parse_value(field, valid), valid)
        for invalid in ("24:00", "01:60", "2:7", "* * * * *"):
            with self.assertRaises(SettingsError):
                parse_value(field, invalid)

    def test_nightly_and_manual_requests_share_one_calculation(self):
        """Duplicate submissions, an active worker and stale dispatches are coalesced."""
        with TemporaryDirectory() as work:
            directory = Path(work)
            raw = Mock()
            raw.get.return_value = None
            for manual in (True, False):
                self.assertEqual(stats.request_snapshot(directory), "queued")
                self.assertEqual(stats.request_snapshot(directory), "already_queued")

                def empty_history(_client, _end):
                    self.assertEqual(stats.request_snapshot(directory), "running")
                    return iter(())

                with patch.object(
                    stats, "_foreground_busy", return_value=False
                ), patch.object(
                    stats, "_history_pages", side_effect=empty_history
                ), patch.object(
                    stats, "_webmail_history", return_value=[]
                ) as read_history:
                    with stats.statistics_refresh(directory, manual) as claimed:
                        self.assertTrue(claimed)
                        stats.refresh_snapshot(raw, directory, lambda: False)
                    with stats.statistics_refresh(directory, True) as claimed:
                        self.assertFalse(claimed)
                    read_history.assert_called_once()
                self.assertIsNotNone(stats.read_snapshot(directory))
                self.assertFalse((directory / stats.REFRESH_REQUEST).exists())
