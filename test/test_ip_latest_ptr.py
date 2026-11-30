"""Verify latest PTR selection and classification in the IP header."""

import ast
from pathlib import Path
import shutil
import subprocess
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import Mock
from unittest.mock import patch

from flask import Flask, jsonify
from ptrclassify import PTRClassifier

ROOT = Path(__file__).resolve().parents[1]


class LatestPtrTest(TestCase):
    """Run the endpoint with deterministic history and real classifier rules."""

    def setUp(self):
        tree = ast.parse((ROOT / "webapp/app/views.py").read_text())
        view = next(
            item
            for item in tree.body
            if isinstance(item, ast.ClassDef) and item.name == "IPDetailView"
        )
        view.bases = []
        view.body = [
            item
            for item in view.body
            if isinstance(item, ast.FunctionDef)
            and item.name in {"latest_ptr", "_extract_hostname_details"}
        ]
        for item in view.body:
            if item.name == "latest_ptr":
                item.decorator_list = []
        self.timestamps = {
            "new": {"last_seen": 30},
            "old": {"last_seen": 20},
            "earliest": {"last_seen": 10},
            "min_seen": 10,
            "max_seen": 30,
        }
        self.documents = {
            "new": {
                "id": "new",
                "body": {"hostnames": [{"type": "user", "name": "x.test"}]},
            },
            "old": {
                "id": "old",
                "body": {
                    "hostnames": [
                        {
                            "type": "PTR",
                            "name": "188.147.228.101.nat.umts.dynamic.t-mobile.pl.",
                        }
                    ]
                },
            },
            "earliest": {
                "id": "earliest",
                "body": {"hostnames": [{"type": "PTR", "name": "older.test"}]},
            },
        }
        self.index = Mock()
        self.index.get_documents.side_effect = lambda query: SimpleNamespace(
            results=[
                self.documents[uid]
                for uid in reversed(query["ids"])
                if uid in self.documents
            ]
        )
        namespace = {
            "is_valid_ip": lambda ip: ip in {"8.8.8.8", "2001:4860:4860::8888"},
            "jsonify": jsonify,
            "KVrocksIndexer": lambda *_args: SimpleNamespace(
                get_timestamp_for_ip=lambda _ip: self.timestamps
            ),
            "db": SimpleNamespace(
                app=SimpleNamespace(config={"KVROCKS_HOST": "", "KVROCKS_PORT": 0})
            ),
            "client": SimpleNamespace(index=lambda _name: self.index),
            "BATCH_SIZE": 2,
            "ptr_classifier": PTRClassifier(),
        }
        module = ast.fix_missing_locations(ast.Module(body=[view], type_ignores=[]))
        exec(compile(module, "<PTR test>", "exec"), namespace)
        self.view = namespace["IPDetailView"]()
        self.app = Flask(__name__)

    def test_latest_ptr_across_ip_history_and_unordered_backend_results(self):
        with self.app.test_request_context():
            data = self.view.latest_ptr("8.8.8.8").get_json()
        self.assertEqual(data["ptr"], "188.147.228.101.nat.umts.dynamic.t-mobile.pl.")
        self.assertIn('ptrclassify:allocation="dynamic"', data["labels"])
        self.assertIn('ptrclassify:access="mobile"', data["labels"])
        self.assertEqual(self.index.get_documents.call_count, 1)

    def test_older_ptr_and_missing_observations(self):
        del self.documents["old"]
        with self.app.test_request_context():
            data = self.view.latest_ptr("2001:4860:4860::8888").get_json()
        self.assertEqual(data["ptr"], "older.test")
        self.assertEqual(self.index.get_documents.call_count, 2)

    def test_no_ptr_and_invalid_address(self):
        self.documents["old"]["body"]["hostnames"] = []
        self.documents["earliest"]["body"]["hostnames"] = []
        with self.app.test_request_context():
            self.assertEqual(
                self.view.latest_ptr("8.8.8.8").get_json(), {"ptr": None, "labels": []}
            )
            response, status = self.view.latest_ptr("bad")
        self.assertEqual(status, 400)
        self.assertEqual(response.get_json()["error"], "Invalid IP")

    def test_unclassified_ptr_still_appears(self):
        self.documents["old"]["body"]["hostnames"] = [
            {"type": "PTR", "name": "example.invalid"}
        ]
        with self.app.test_request_context():
            data = self.view.latest_ptr("8.8.8.8").get_json()
        self.assertEqual(data, {"ptr": "example.invalid", "labels": []})

    def test_registered_route_reuses_detail_permission(self):
        from app import app, appbuilder
        from app.views import IPDetailView

        self.assertEqual(IPDetailView.latest_ptr._permission_name, "detail")
        with patch.object(appbuilder.sm, "has_access", return_value=False), patch(
            "app.views.KVrocksIndexer"
        ) as indexer:
            response = app.test_client().get("/ip/8.8.8.8/ptr")
        self.assertIn(response.status_code, (302, 403))
        indexer.assert_not_called()

    def test_registered_route_returns_labels(self):
        from app import app, appbuilder

        indexer = SimpleNamespace(get_timestamp_for_ip=lambda _ip: self.timestamps)
        with patch.object(appbuilder.sm, "has_access", return_value=True), patch(
            "app.views.KVrocksIndexer", return_value=indexer
        ), patch("app.views.client.index", return_value=self.index), patch(
            "app.utils.index_activity.foreground_activity"
        ):
            response = app.test_client().get("/ip/8.8.8.8/ptr")
        self.assertEqual(response.status_code, 200)
        self.assertIn('ptrclassify:allocation="dynamic"', response.json["labels"])

    @skipUnless(shutil.which("node"), "Node.js required for PTR header checks")
    def test_header_rendering(self):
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
