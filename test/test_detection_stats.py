"""Unique endpoints, explicit audit evidence, bounded history and atomic charts."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from test.test_kvrocks_search import make_indexer

from app.utils import detection_stats as stats
from app.utils.cipher_audit import port_pqc_result
from plum_settings.registry import SETTINGS, SettingsError, parse_value

# pylint: disable=protected-access


class DetectionStatsTest(unittest.TestCase):
    """Use the production reducer and Redis command shapes with isolated fixtures."""

    def test_latest_informative_observation_per_chart(self):
        """Snapshots deduplicate endpoints and keep web and TLS evidence independent."""
        rules = {
            "a": {"tags": ["type:webserver", "product:httpd"]},
            "n": {"tags": ["type:webserver", "product:nginx"]},
            "w": {"tags": ["type:cms", "product:wordpress"]},
        }
        counts = stats.DetectionCounts(rules)
        endpoint = (8443, "2001:db8::1")
        counts.observe(endpoint, {"proto:tls", "proto:http"}, {}, None)
        counts.observe(
            endpoint,
            {"type:webserver", "product:nginx", "product:wordpress"},
            {"n", "w"},
            "negative",
        )
        counts.observe(
            endpoint,
            {"type:webserver", "product:httpd", "proto:pqc_ready"},
            {"a"},
            "confirmed",
        )
        counts.observe((22, "192.0.2.1"), {"proto:ssh"}, {}, None)
        counts.observe(
            (80, "192.0.2.1"), {"proto:http", "product:wordpress"}, {"w"}, None
        )
        counts.observe((8443, "192.0.2.1"), {"proto:tls"}, {}, None)
        counts.observe((443, "192.0.2.1"), {"proto:pqc_ready"}, {}, None)
        result = counts.snapshot(3_000_000, 0)
        self.assertEqual(result["web"]["total"], 2)
        self.assertEqual(
            [(r["label"], r["count"]) for r in result["web"]["slices"]],
            [("nginx", 1), ("Other", 1)],
        )
        self.assertEqual([r["count"] for r in result["tls"]["slices"]], [1, 1, 1])

    def test_legacy_and_compact_observations(self):
        """Read text-only audits without fetching new, closed or Masscan documents."""
        client = make_indexer(
            {"tags:archived": {"proto:http"}, "engine:masscan": {"mass"}}
        ).r
        for uid in ("mass", "closed", "archived"):
            client.strings[f"uid:{uid}"] = "192.0.2.1"
        client.strings["scan_port:mass"] = json.dumps(
            {
                "protocol": "tcp",
                "port": 443,
                "open_tcp_port": 443,
                "tags": ["proto:tls"],
            }
        )
        client.strings["scan_port:closed"] = json.dumps(
            {
                "protocol": "tcp",
                "port": 22,
                "open": False,
                "pqc": None,
                "tags": ["proto:tls"],
            }
        )

        def fetch(query):
            self.assertEqual(query["ids"], ["archived"])
            script = {"id": "cipher-audit"}
            if "body.ports.scripts.output" in query["fields"]:
                script["output"] = (
                    "\n  Post-Quantum Cryptography: False\n  tls_supported: TLSv1.2"
                )
            port = {
                "portid": "8443",
                "protocol": "tcp",
                "state": {"state": "open"},
                "scripts": [script],
            }
            return SimpleNamespace(
                results=[{"id": "archived", "body": {"ports": [port]}}]
            )

        index = Mock()
        index.get_documents.side_effect = fetch
        counts = stats.DetectionCounts({})
        self.assertEqual(
            stats._add_page(counts, client, index, ["mass", "closed", "archived"]), 0
        )
        self.assertEqual(index.get_documents.call_count, 2)
        self.assertEqual(
            counts.tls,
            {(443, "192.0.2.1"): None, (8443, "192.0.2.1"): "negative"},
        )
        self.assertEqual(len(counts.web), 1)
        self.assertIsNone(
            port_pqc_result(
                {"scripts": [{"id": "cipher-audit", "output": "ERROR: no TLS reply"}]}
            )
        )
        self.assertEqual(
            port_pqc_result(
                {
                    "scripts": [
                        {
                            "id": "cypher-audit",
                            "Post-Quantum Cryptography": "Unknown",
                            "tls_supported": "TLSv1.2",
                        }
                    ]
                }
            ),
            "unknown",
        )

    def test_each_open_tcp_port_counts_once_per_ip(self):
        """Duplicate observations across engines and pages share the same port/IP."""
        client = make_indexer({"engine:masscan": {"new"}}).r
        counts = stats.DetectionCounts({})
        index = Mock()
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
                    "pqc": "negative" if uid == "older" else None,
                    "tags": ["proto:http", "proto:tls"],
                }
            )
            stats._add_page(counts, client, index, [uid])
        expected = {(443, "2001:db8::1"), (8443, "2001:db8::1"), (443, "192.0.2.1")}
        self.assertEqual(set(counts.web), expected)
        self.assertEqual(set(counts.tls), expected)
        self.assertEqual(counts.tls[(443, "2001:db8::1")], "negative")
        index.get_documents.assert_not_called()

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
            ), patch.object(stats, "_history_pages", return_value=iter([])):
                stats.refresh_snapshot(raw, Mock(), directory, lambda: False)
            previous = stats.read_snapshot(directory)
            self.assertEqual(previous["tls"]["total"], 0)
            with patch.object(
                stats, "_foreground_busy", side_effect=TimeoutError
            ), self.assertRaises(TimeoutError):
                stats.refresh_snapshot(raw, Mock(), directory, lambda: False)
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
            raw, index = Mock(), Mock()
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
                ) as read_history:
                    stats.refresh_snapshot(
                        raw, index, directory, lambda: False, requested_only=manual
                    )
                    stats.refresh_snapshot(
                        raw, index, directory, lambda: False, requested_only=True
                    )
                    read_history.assert_called_once()
                self.assertIsNotNone(stats.read_snapshot(directory))
                self.assertFalse((directory / stats.REFRESH_REQUEST).exists())
