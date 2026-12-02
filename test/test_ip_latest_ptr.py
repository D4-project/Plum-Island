"""Verify GUI PTR reads against the Kvrocks index and route permissions."""

from pathlib import Path
import shutil
import subprocess
from unittest import TestCase, skipUnless
from unittest.mock import patch

from app import app, appbuilder
from app.utils.kvrocks import KVrocksIndexer
from app.views import IPDetailView
from test.test_ptr_search import PtrStore

ROOT = Path(__file__).resolve().parents[1]
PTR = "188.147.228.101.nat.umts.dynamic.t-mobile.pl"


class LatestPtrTest(TestCase):
    """Exercise both PTR displays with a real indexer and isolated storage."""

    def setUp(self):
        """Keep the view's backend reads local and verify its source choice."""
        self.store = PtrStore()
        indexer = KVrocksIndexer.__new__(KVrocksIndexer)
        indexer.r = self.store
        self.access = self.enterContext(
            patch.object(appbuilder.sm, "has_access", return_value=True)
        )
        self.indexer = self.enterContext(
            patch(
                "app.views.KVrocksIndexer", wraps=KVrocksIndexer, return_value=indexer
            )
        )
        self.meili = self.enterContext(patch("app.views.client.index"))
        self.addCleanup(self.meili.assert_not_called)
        self.enterContext(patch("app.utils.index_activity.foreground_activity"))
        self.http = app.test_client()

    def test_registered_route_returns_labels_and_history(self):
        """Return historical names and the latest ties from the IP timeline."""
        self.store.data["ip_ptr_seen:8.8.8.8"] = {
            "old|older.test": 20,
            "new|second.test": 30,
            f"new|{PTR}": 30,
        }
        response = self.http.get("/ip/8.8.8.8/ptr")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["ptr"], PTR)
        self.assertEqual(response.json["last_seen"], 30)
        self.assertEqual(response.json["latest"], [PTR, "second.test"])
        self.assertEqual(
            response.json["records"][-1], {"name": "older.test", "last_seen": 20}
        )
        self.assertIn('ptrclassify:allocation="dynamic"', response.json["labels"])
        self.assertIn('ptrclassify:access="mobile"', response.json["labels"])

    def test_unclassified_ptr_still_appears(self):
        """A PTR with no classifier labels remains visible."""
        self.store.data["ip_ptr_seen:2001:4860:4860::8888"] = {
            "one|example.invalid": 50
        }
        response = self.http.get("/ip/2001:4860:4860::8888/ptr")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["ptr"], "example.invalid")
        self.assertEqual(response.json["labels"], [])

    def test_empty_timeline_and_invalid_address(self):
        """Return an empty header while data awaits PTR reconciliation."""
        self.store.data["ip:8.8.8.8"] = {"legacy"}
        self.assertEqual(
            self.http.get("/ip/8.8.8.8/ptr").json, {"ptr": None, "labels": []}
        )
        response = self.http.get("/ip/bad/ptr")
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json["error"], "Invalid IP")

    def test_registered_route_reuses_detail_permission(self):
        """An unauthorized request never reaches a search backend."""
        self.assertEqual(IPDetailView.latest_ptr._permission_name, "detail")
        self.access.return_value = False
        response = self.http.get("/ip/8.8.8.8/ptr")
        self.assertIn(response.status_code, (302, 403))
        self.indexer.assert_not_called()

    def test_search_rows_share_the_latest_ptr_with_the_ip_header(self):
        """Use the host timeline even for older searches or new scans with no PTR."""
        self.store.data.update(
            {
                "ip:8.8.8.8": {"old", "new"},
                "ip:1.1.1.1": {"no-ptr"},
                "doc:old": {"first_seen": "100", "last_seen": "120"},
                "doc:new": {"first_seen": "200", "last_seen": "250"},
                "doc:no-ptr": {"first_seen": "210", "last_seen": "250"},
                "ip_ptr_seen:8.8.8.8": {
                    "old|first.example.org": 120,
                    "new|z.example.org": 210,
                    "new|a.example.org": 210,
                },
                "tags:new": {"proto:http"},
                "fqdn_requesteds:new": {"requested.example.org"},
            }
        )
        header = self.http.get("/ip/8.8.8.8/ptr").json
        self.assertEqual(header["ptr"], "a.example.org")
        for end in (300, 175):
            with self.subTest(end=end):
                response = self.http.post(
                    "/kvsearchview/tags",
                    json={"ips": ["8.8.8.8", "1.1.1.1"], "from_ts": 100, "to_ts": end},
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    response.json["ptr_hostnames_by_ip"],
                    {"8.8.8.8": [header["ptr"]], "1.1.1.1": []},
                )
                self.assertEqual(
                    response.json["tags_by_ip"]["8.8.8.8"],
                    ["proto:http"] if end == 300 else [],
                )
                self.assertEqual(
                    response.json["requested_hostnames_by_ip"]["8.8.8.8"],
                    ["requested.example.org"] if end == 300 else [],
                )

    @skipUnless(shutil.which("node"), "Node.js required for PTR header checks")
    def test_ptr_rendering(self):
        """Keep both themes connected and render the PTR ahead of requested names."""
        subprocess.run(
            [shutil.which("node"), str(ROOT / "test/ip_latest_ptr_ui.js")],
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
        for name in ("ip_detail.html", "themes/plum/ip_detail.html"):
            source = (ROOT / "webapp/app/templates" / name).read_text()
            self.assertIn('id="ip-latest-ptr"', source)
            self.assertIn("IPDetailView.latest_ptr", source)
            self.assertIn("js/ip_latest_ptr.js", source)
