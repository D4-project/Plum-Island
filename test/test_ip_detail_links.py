"""Check tag-driven IP page links without querying external services."""

import ast
import logging
import json
import shutil
import subprocess
import unittest
from datetime import datetime, timezone
from pathlib import Path
from app.utils.cipher_audit import cipher_audit_display
from app.utils.scan_ports import read_scan_ports
from test.test_kvrocks_search import make_indexer
from types import SimpleNamespace

from ip_links import port_web_scheme
from jinja2 import ChoiceLoader, DictLoader, Environment, FileSystemLoader
from scanner_reports import display_scripts, report_engine
from tagrules import normalize_tags

ROOT = Path(__file__).resolve().parents[1]


class IpDetailLinksTest(unittest.TestCase):
    """Use this observation's HTTP tag and this port's TLS evidence."""

    def test_schemes_require_http_tag_and_use_port_tls_evidence(self):
        """Service names alone must not create links on untagged observations."""
        detection = {"scripts": [{"id": "masscan-detection", "service": "ssl"}]}
        self.assertEqual(port_web_scheme(detection, ["proto:tls"]), "")
        self.assertEqual(
            port_web_scheme(detection, ["proto:http", "proto:tls"]), "https"
        )
        for port in (
            {"portid": "80", "service": {"name": "http"}},
            {"portid": "443", "service": {"name": "https"}},
            {"portid": "8443", "scripts": [{"id": "ssl-cert"}]},
        ):
            self.assertEqual(port_web_scheme(port, []), "")
            self.assertEqual(port_web_scheme(port, ["proto:ssh"]), "")
        for service in (
            {"name": "https"},
            {"name": "https-alt"},
            {"name": "ssl"},
            {"name": "ssl/http"},
            {"name": "http", "tunnel": "SSL"},
            {"name": "unknown", "tunnel": "tls"},
        ):
            with self.subTest(service=service):
                self.assertEqual(
                    port_web_scheme(
                        {"portid": "8443", "service": service}, ["proto:http"]
                    ),
                    "https",
                )
        self.assertEqual(
            port_web_scheme({"scripts": [{"id": "ssl-cert"}]}, ["proto:http"]), "https"
        )
        self.assertEqual(
            port_web_scheme(
                {"portid": "8080", "service": {"name": "unknown"}}, ["proto:http"]
            ),
            "http",
        )
        # Port 443 alone does not override actual plain HTTP evidence.
        self.assertEqual(
            port_web_scheme(
                {"portid": "443", "service": {"name": "http"}}, ["proto:http"]
            ),
            "http",
        )

    @staticmethod
    def _detail_fixture():
        """Load the actual view with fake storage, without app startup."""
        indexer = make_indexer(
            {
                "ip:8.8.8.8": {"old", "new"},
                "tags:old": {"proto:http"},
                "tags:new": {"product:nginx", "vendor:nginx"},
            }
        )
        documents = {}
        fetched = []
        for number in range(1000):
            uid = f"other-{number}"
            indexer.r.sets["ip:8.8.8.8"].add(uid)
            indexer.r.sets[f"fqdn_requesteds:{uid}"] = {"new.example.org"}
        for uid, timestamp, service, host in (
            ("old", 200, {"name": "http", "tunnel": "ssl"}, "old.example.org"),
            ("new", 300, {"name": "https"}, "new.example.org"),
        ):
            indexer.r.hashes[f"doc:{uid}"] = {
                "first_seen": timestamp,
                "last_seen": timestamp,
            }
            documents[uid] = {
                "body": {
                    "hostnames": [{"type": "user", "name": host}],
                    "ports": [
                        {"portid": "8443", "protocol": "tcp", "service": service},
                        {
                            "portid": "8080",
                            "protocol": "tcp",
                            "service": {"name": "unknown"},
                        },
                    ],
                }
            }
            indexer.r.sets[f"fqdn_requesteds:{uid}"] = {host}

        def load_document(_index, uid):
            """Provide the load document test fixture."""
            fetched.append(uid)
            return documents[uid], False, None

        tree = ast.parse((ROOT / "webapp/app/views.py").read_text())
        view = next(
            node
            for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == "IPDetailView"
        )
        view.bases = []
        view.body = [
            node
            for node in view.body
            if isinstance(node, ast.FunctionDef)
            and node.name
            in {
                "detail",
                "observation_scope",
                "_safe_timestamp_to_display",
                "_port_group_sort_key",
                "_extract_hostname_details",
            }
        ]
        for node in view.body:
            if node.name == "detail":
                node.decorator_list = []  # Auth is outside this isolated view test.
        from app.utils import requested_history

        namespace = {
            "requested_history": requested_history,
            "datetime": datetime,
            "timezone": timezone,
            "is_valid_ip": lambda ip: ip == "8.8.8.8",
            "KVrocksIndexer": lambda *_args: indexer,
            "KVSearchView": SimpleNamespace(load_meili_document=load_document),
            "request": SimpleNamespace(args={"hostname": "OLD.example.org"}),
            "make_response": lambda message, status: (message, status),
            "client": SimpleNamespace(index=lambda _name: None),
            "db": SimpleNamespace(
                app=SimpleNamespace(
                    config={"KVROCKS_HOST": "unused", "KVROCKS_PORT": 0}
                )
            ),
            "normalize_tags": normalize_tags,
            "BATCH_SIZE": 64,
            "read_scan_ports": read_scan_ports,
            "url_for": lambda *_args, **_kwargs: "/observation",
            "port_web_scheme": port_web_scheme,
            "report_engine": report_engine,
            "logger": logging.getLogger(__name__),
        }
        module = ast.fix_missing_locations(ast.Module(body=[view], type_ignores=[]))
        exec(  # pylint: disable=exec-used
            compile(module, "<isolated IPDetailView>", "exec"), namespace
        )
        instance = namespace["IPDetailView"]()
        instance.render_template = lambda _name, **context: context
        return instance, indexer, documents, namespace, fetched

    def test_indexed_observation_renders_without_source_fetch(self):
        """Ports and matching tags render before an observation is opened."""
        instance, indexer, _documents, _namespace, fetched = self._detail_fixture()
        indexer.r.strings["scan_port:old"] = json.dumps(
            {
                "port": 443,
                "protocol": "tcp",
                "ttl": 52,
                "service": "https",
                "tags": ["proto:tls", "vendor:nginx"],
                "open_tcp_port": 443,
            }
        )
        context = instance.detail("8.8.8.8")
        observation = context["port_cards"][0]["observations"][0]
        self.assertEqual(observation["reason_ttl"], 52)
        self.assertEqual(observation["engine"], "nmap")
        self.assertEqual(observation["tags"], ["proto:tls", "vendor:nginx"])
        self.assertEqual(observation["details_url"], "/observation")
        self.assertEqual(fetched, [])

        indexer.r.sets["engine:masscan"] = {"old"}
        context = instance.detail("8.8.8.8")
        self.assertEqual(
            context["port_cards"][0]["observations"][0]["engine"], "masscan"
        )
        self.assertEqual(fetched, [])

    def test_engine_from_source_when_summary_is_missing(self):
        """Legacy reports default to Nmap; explicit source metadata wins."""
        instance, _indexer, documents, _namespace, _fetched = self._detail_fixture()
        for marker, expected in ((None, "nmap"), ("masscan", "masscan")):
            with self.subTest(marker=marker):
                documents["old"]["body"]["engine"] = marker
                context = instance.detail("8.8.8.8")
                for card in context["port_cards"]:
                    for observation in card["observations"]:
                        self.assertEqual(observation["engine"], expected)

    def test_detail_keeps_tag_and_tls_decisions_per_observation(self):
        """Only selected reports are loaded; per-observation tags remain intact."""
        instance, indexer, documents, namespace, fetched = self._detail_fixture()
        context = instance.detail("8.8.8.8")
        cards = {card["portid"]: card for card in context["port_cards"]}
        self.assertEqual(
            [item["web_scheme"] for item in cards["8443"]["observations"]],
            ["https"],
        )
        self.assertEqual(
            [item["web_scheme"] for item in cards["8080"]["observations"]], ["http"]
        )
        self.assertEqual(
            context["requested_hostnames"], ["new.example.org", "old.example.org"]
        )
        self.assertEqual(context["ip_tags"], ["proto:http"])
        self.assertEqual(
            [item["last_seen_epoch"] for item in cards["8443"]["observations"]],
            [200],
        )
        self.assertEqual(cards["8443"]["observations"][0]["first_seen_epoch"], 200)
        self.assertEqual(fetched, ["old"])
        self.assertEqual(context["total_documents"], 1)
        namespace["request"].args = {"hostname": "new.example.org"}
        # Only the metadata catalogue is read for unrelated histories.
        # Remove the synthetic history before visiting its group.
        indexer.r.sets["ip:8.8.8.8"] = {"old", "new"}
        context = instance.detail("8.8.8.8")
        self.assertEqual(fetched, ["old", "new"])
        self.assertEqual(context["ip_tags"], ["product:nginx", "vendor:nginx"])
        self.assertTrue(
            all(
                observation["web_scheme"] == ""
                for card in context["port_cards"]
                for observation in card["observations"]
            )
        )
        namespace["request"].args = {}
        context = instance.detail("8.8.8.8")
        self.assertEqual(context["port_cards"], [])
        self.assertEqual(context["total_documents"], 0)
        self.assertEqual(fetched, ["old", "new"])
        namespace["request"].args = {"hostname": "unrelated.example.org"}
        self.assertEqual(instance.detail("8.8.8.8")[1], 404)
        self.assertEqual(fetched, ["old", "new"])

        indexer.r.sets["ip:8.8.8.8"].add("ip-only")
        documents["ip-only"] = {
            "body": {"ports": [{"protocol": "tcp", "portid": "22"}]}
        }
        namespace["request"].args = {}
        context = instance.detail("8.8.8.8")
        self.assertEqual(fetched[-1], "ip-only")
        self.assertEqual(context["total_documents"], 1)
        self.assertEqual(context["port_cards"][0]["portid"], "22")

        namespace["KVSearchView"].load_meili_document = lambda _index, uid: (
            None,
            True,
            f"Missing document {uid}",
        )
        context = instance.detail("8.8.8.8")
        self.assertEqual(context["port_cards"], [])
        self.assertEqual(context["unmapped_documents"][0]["uid"], "ip-only")

    def test_fragment_is_scoped_escaped_and_without_page_scripts(self):
        """Both HTTP forms reuse the same static blocks, with autoescaping."""
        environment = Environment(
            loader=ChoiceLoader(
                [
                    DictLoader(
                        {
                            "appbuilder/base.html": "{% block content %}{% endblock %}",
                            "appbuilder/general/lib.html": (
                                "{% macro panel_begin(a,b) %}{% endmacro %}"
                                "{% macro panel_end() %}{% endmacro %}"
                            ),
                        }
                    ),
                    FileSystemLoader(ROOT / "webapp/app/templates"),
                ]
            ),
            autoescape=True,
        )
        environment.globals.update(
            baselib=SimpleNamespace(get_nonce=lambda: ""),
            url_for=lambda *_args, **_kwargs: "/unused",
            csrf_token=lambda: "csrf-test",
            appbuilder=SimpleNamespace(
                sm=SimpleNamespace(has_access=lambda *_args: True)
            ),
        )
        values = {
            "ip": "2001:db8::1",
            "selected_hostname": "example.org",
            "requested_hostnames": ["example.org"],
            "ip_tags": ["product:<script>"],
            "total_documents": 1,
            "total_ports": 0,
            "port_cards": [],
            "warnings": ["<script>alert(1)</script>"],
            "unmapped_documents": [],
        }
        environment.filters["scanner_scripts"] = display_scripts
        environment.filters["cipher_audit"] = cipher_audit_display
        template = environment.get_template("ip_detail.html")
        fragment = template.render(fragment=True, **values)
        self.assertIn('id="ip-scan-group"', fragment)
        self.assertIn('id="ip-scan-summary"', fragment)
        self.assertIn("&lt;script&gt;", fragment)
        self.assertNotIn("<script", fragment)
        self.assertNotIn('id="ip-whois"', fragment)
        self.assertNotIn(
            'id="ip-pdns-resolve"', template.render(fragment=False, **values)
        )
        full = template.render(fragment=False, config={"PDNS_ENABLED": True}, **values)
        self.assertIn('id="ip-pdns-resolve"', full)
        self.assertIn('title="Resolve"', full)
        self.assertIn("Active DNS", full)
        # Progress is created in the timeline's axis row, not below the button.
        self.assertNotIn('id="ip-pdns-resolve-progress"', full)
        self.assertIn("#ip-pdns-resolve-progress {\n    height: 24px;", full)
        environment.globals["appbuilder"].sm.has_access = lambda *_args: False
        self.assertNotIn(
            'id="ip-pdns-resolve"',
            template.render(fragment=False, config={"PDNS_ENABLED": True}, **values),
        )
        self.assertEqual(full.count('id="ip-scan-group"'), 1)
        self.assertEqual(full.count('id="ip-scan-summary"'), 1)
        self.assertIn('value="example.org" selected', full)
        self.assertIn('id="ip-whois"', full)

        script = {
            "id": "masscan-detection",
            "service": "ssh",
            "output": "<test-banner>",
        }
        observation = {"port": {"scripts": [script]}, "user_hostnames": []}
        values["port_cards"] = [
            {"protocol": "tcp", "portid": "2222", "observations": [observation]}
        ]
        for name in ("ip_detail.html", "themes/plum/ip_detail.html"):
            with self.subTest(theme=name):
                html = environment.get_template(name).render(fragment=True, **values)
                self.assertIn(">banner</div>", html)
                self.assertNotIn("Masscan — detection", html)
                self.assertEqual(html.count("&lt;test-banner&gt;"), 1)
                self.assertIn("&lt;test-banner&gt;", html)
                script["output"] = "a" * 200 + "<complete-banner>"
                expanded = environment.get_template(name).render(
                    fragment=True, **values
                )
                self.assertNotIn("<summary>Full output</summary>", expanded)
                self.assertIn("a" * 200 + "&lt;complete-banner&gt;", expanded)
                self.assertNotIn("<complete-banner>", expanded)
                script["output"] = " ALERT(0x0246) "
                observation["port"]["scripts"] = [
                    script,
                    {"id": "banner", "output": " ALERT(0x0246) "},
                ]
                alert = environment.get_template(name).render(fragment=True, **values)
                self.assertEqual(alert.count("ALERT(0x0246)"), 1)
                self.assertNotIn("Full output", alert)
                self.assertNotIn("masscan-detection", alert)
                observation["port"]["scripts"] = [script]
                script["output"] = "<test-banner>"

    def test_cipher_audit_summary_and_closed_details(self):
        """Show only the audit summary before opening details, including old captures."""
        environment = Environment(
            loader=FileSystemLoader(ROOT / "webapp/app/templates"), autoescape=True
        )
        environment.filters.update(
            scanner_scripts=display_scripts, cipher_audit=cipher_audit_display
        )
        template = environment.get_template("ip_observation_details.html")
        legacy = {
            "output": "\r\n  Post-Quantum Cryptography: False\r\n"
            "  tls_supported: TLSv1.2, TLSv1.3\r\n"
            "  sni_requested: <sni.example>\r\n"
            "  details:\r\n    TLSv1.3:\r\n      sni_requested: <nested-name>"
        }
        structured = {
            "Post-Quantum Cryptography": False,
            "tls_supported": "TLSv1.2, TLSv1.3",
            "sni_requested": "<sni.example>",
            "details": {"TLSv1.3": {"sni_requested": "<nested-name>"}},
        }
        for script_id, output in (
            ("cipher-audit", structured),
            ("cypher-audit", legacy),
            ("cypher-list", legacy),
        ):
            with self.subTest(script_id=script_id):
                script = dict(output, id=script_id)
                html = template.render(observation={"port": {"scripts": [script]}})
                visible, _, details = html.partition("<details")
                self.assertIn(">Cipher audit</div>", visible)
                self.assertIn(
                    "<pre>Post-Quantum Cryptography: False\n"
                    "tls_supported: TLSv1.2, TLSv1.3\n"
                    "sni_requested: &lt;sni.example&gt;</pre>",
                    visible,
                )
                self.assertNotIn("nested-name", visible)
                self.assertIn("<summary>Details</summary>", details)
                self.assertIn("&lt;nested-name&gt;", details)
                self.assertNotIn("open", details.split(">", 1)[0])
                self.assertNotIn("<sni.example>", html)
                self.assertNotIn("<nested-name>", html)

        failure = {"id": "cipher-audit", "output": "ERROR: no TLS reply"}
        html = template.render(observation={"port": {"scripts": [failure]}})
        self.assertNotIn("ERROR: no TLS reply", html.partition("<details")[0])
        self.assertIn("ERROR: no TLS reply", html.partition("<details")[2])

    @unittest.skipUnless(shutil.which("node"), "Node.js required for cache checks")
    def test_hostname_cache(self):
        """Cached groups and stale replies cannot override the current selection."""
        subprocess.run(
            [
                shutil.which("node"),
                str(Path(__file__).with_name("ip_hostname_groups_ui.js")),
            ],
            check=True,
            timeout=20,
            capture_output=True,
            text=True,
        )

    @unittest.skipUnless(shutil.which("node"), "Node.js required for observation checks")
    def test_observation_details_load_on_selection(self):
        """Load the selected observations and allow failed requests to be retried."""
        subprocess.run(
            [shutil.which("node"), str(Path(__file__).with_name("ip_observation_details_ui.js"))],
            cwd=ROOT,
            check=True,
            timeout=20,
            capture_output=True,
            text=True,
        )

    @unittest.skipUnless(shutil.which("node"), "Node.js required for timeline checks")
    def test_port_timelines(self):
        """Exercise shared-scale layout and DOM interactions without backends."""
        subprocess.run(
            [
                shutil.which("node"),
                str(Path(__file__).with_name("ip_port_timeline_ui.js")),
            ],
            check=True,
            timeout=20,
            capture_output=True,
            text=True,
        )

    @unittest.skipUnless(shutil.which("node"), "Node.js required for period checks")
    def test_period_web_links(self):
        """Keep web evidence within the selected port, hostname and period."""
        subprocess.run(
            [shutil.which("node"), str(Path(__file__).with_name("ip_observation_period_ui.js"))],
            check=True,
            timeout=20,
            capture_output=True,
            text=True,
        )

    @unittest.skipUnless(shutil.which("node"), "Node.js required for IP link checks")
    def test_browser_links(self):
        """Check actual JS URL builders and observation switching."""
        subprocess.run(
            [
                shutil.which("node"),
                str(Path(__file__).with_name("ip_detail_links_ui.js")),
            ],
            check=True,
            timeout=20,
            capture_output=True,
            text=True,
        )


if __name__ == "__main__":
    unittest.main()
