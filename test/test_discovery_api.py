"""Authenticated discovery contract without live databases or scan backends."""

from contextlib import ExitStack
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from flask import g
from app import app, appbuilder
from app import discovery_api as api
from app.views import KVSearchView, IPDetailView


class DiscoveryApiTest(unittest.TestCase):
    """Keep actual FAB route protection; replace identity/permissions and storage."""

    def setUp(self):
        self.client = app.test_client()
        self.owner = SimpleNamespace(id=71)
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.guards.enter_context(
            patch.object(appbuilder.sm, "is_item_public", return_value=False)
        )

    def authorize(self, allowed=True):
        """Provide the JWT identity exactly where FAB stores it."""

        def verify():
            g.user = self.owner

        self.guards.enter_context(
            patch(
                "flask_appbuilder.security.decorators.verify_jwt_in_request",
                side_effect=verify,
            )
        )
        self.guards.enter_context(
            patch.object(appbuilder.sm, "has_access", return_value=allowed)
        )

    def post(self, name, data):
        """Call a registered endpoint."""
        return self.client.post("/api/v1/discovery/" + name, json=data)

    def test_all_routes_require_auth_and_permission(self):
        """No adapter grants access merely because the MCP client is connected."""
        for name in ("search", "count", "token_search", "show_ip", "tags", "headers"):
            self.assertIn(self.post(name, {}).status_code, (401, 403))
        self.assertIn(
            self.client.get("/api/v1/discovery/search_help").status_code, (401, 403)
        )
        self.authorize(False)
        with patch.object(api, "KVrocksIndexer") as backend:
            for name in (
                "search",
                "count",
                "token_search",
                "show_ip",
                "tags",
                "headers",
            ):
                self.assertEqual(self.post(name, {}).status_code, 403)
            self.assertEqual(
                self.client.get("/api/v1/discovery/search_help").status_code, 403
            )
        backend.assert_not_called()

    def test_real_login_jwt_and_separate_method_permissions(self):
        """Exercise actual FAB login/JWT without replacing auth or access checks."""
        with app.app_context():
            role = appbuilder.sm.add_role("VirionContractTest")
            grant = appbuilder.sm.add_permission_view_menu(
                "can_search_help", "DiscoveryApi"
            )
            role.permissions = [grant]
            user = appbuilder.sm.add_user(
                "virion-contract-test",
                "Virion",
                "Test",
                "virion@example.invalid",
                role,
                password="test-only-password",
            )
            self.assertIsNotNone(user)
            response = self.client.post(
                "/api/v1/security/login",
                json={
                    "username": "virion-contract-test",
                    "password": "test-only-password",
                    "provider": "db",
                },
            )
            self.assertEqual(response.status_code, 200)
            headers = {"Authorization": "Bearer " + response.json["access_token"]}
            result = self.client.get("/api/v1/discovery/search_help", headers=headers)
            self.assertEqual(result.status_code, 200, result.json)
            denied = self.client.post(
                "/api/v1/discovery/search", json={"query": "port:443"}, headers=headers
            )
            self.assertEqual(denied.status_code, 403)

    @staticmethod
    def page(ips=None, more=True):
        """Minimal real executor-shaped response."""
        return {
            "status": True,
            "results": ips or {},
            "time_range": {"from_ts": 100, "to_ts": 300},
            "pagination": {"has_more": more, "next_cursor": 199},
            "search_id": None,
        }

    def test_search_forwards_grammar_dates_and_binds_retryable_cursor(self):
        """Empty windows continue; signed cursors bind user, dates and seen IPs."""
        self.authorize()
        query = "(port:80 OR port:443) AND tag:lang:php"
        with patch.object(
            KVSearchView,
            "execute_search_page",
            side_effect=[
                self.page(),
                self.page({"8.8.8.8": ["uid"]}),
                self.page(more=False),
            ],
        ) as execute:
            first = self.post("search", {"query": query, "from_ts": 100, "to_ts": 300})
            self.assertEqual(first.status_code, 200)
            cursor = first.json["result"]["next_cursor"]
            self.assertTrue(cursor)
            self.assertEqual(execute.call_args.args, (query, 100, 300))
            second = self.post("search", {"cursor": cursor})
            self.assertEqual(execute.call_args.kwargs["window_days"], 2)
            next_cursor = second.json["result"]["next_cursor"]
            final = self.post("search", {"cursor": next_cursor})
            self.assertEqual(execute.call_args.kwargs["seen_ips"], ["8.8.8.8"])
            self.assertIsNone(final.json["result"]["next_cursor"])
        self.owner.id = 72
        self.assertEqual(self.post("search", {"cursor": cursor}).status_code, 403)
        self.owner.id = 71
        self.assertEqual(
            self.post("search", {"cursor": cursor, "query": "port:22"}).status_code, 400
        )
        self.assertEqual(self.post("search", {"cursor": "broken"}).status_code, 410)
        with patch.object(api, "CURSOR_TTL", -1):
            self.assertEqual(self.post("search", {"cursor": cursor}).status_code, 410)

    def test_since_and_invalid_inputs_before_backend_work(self):
        """Reuse controller time parsing; reject booleans, unknown fields and nested syntax."""
        self.authorize()
        with patch.object(
            KVSearchView, "execute_search_page", return_value=self.page(more=False)
        ) as execute:
            self.assertEqual(
                self.post("search", {"query": "port:443 since:7"}).status_code, 200
            )
            self.assertAlmostEqual(
                execute.call_args.args[2] - execute.call_args.args[1],
                7 * 86400,
                delta=86400,
            )
            execute.reset_mock()
            for data in (
                [],
                {"query": "((port:80))"},
                {"query": "invalid:value"},
                {"query": "port:80", "limit": True},
                {"query": "port:80", "limit": 101},
                {"query": "port:80 limit:0"},
                {"query": "port:80 limit:4 limit:1"},
                {"query": "port:80", "from_ts": 300, "to_ts": 100},
                {"query": "port:80", "from_ts": "yesterday"},
                {"query": "port:80", "typo": 1},
            ):
                self.assertEqual(self.post("search", data).status_code, 400, data)
            execute.assert_not_called()

    def test_count_contract_and_validation(self):
        """Bind polling to the user and distinguish a failure from a zero result."""
        self.authorize()
        count_id = "a" * 32
        with patch.object(api, "start_count") as start, patch.object(
            api, "read_count"
        ) as read:
            for data in (
                {},
                {"query": "bad:field"},
                {"query": "port:443", "limit": 1},
                {"count_id": "bad"},
                {"count_id": count_id, "query": "port:22"},
                {"query": "port:443", "from_ts": 200, "to_ts": 100},
            ):
                self.assertEqual(self.post("count", data).status_code, 400, data)
            start.assert_not_called()
            read.assert_not_called()
            start.return_value = {"status": "running", "count_id": count_id}
            response = self.post("count", {"query": "port:443 since:7"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["result"]["count_id"], count_id)
            self.assertGreater(response.json["result"]["retry_after_seconds"], 0)
            self.assertEqual(start.call_args.args[1], self.owner.id)
            self.assertLess(
                start.call_args.args[3]["from_ts"], start.call_args.args[3]["to_ts"]
            )
            read.return_value = {"status": "done", "count": 0}
            self.assertEqual(
                self.post("count", {"count_id": count_id}).json["result"]["count"], 0
            )
            self.assertEqual(read.call_args.args[1:], (self.owner.id, count_id))
            read.return_value = None
            self.assertEqual(
                self.post("count", {"count_id": count_id}).status_code, 410
            )
            read.return_value = {"status": "failed"}
            self.assertEqual(
                self.post("count", {"count_id": count_id}).status_code, 500
            )
            start.return_value = None
            self.assertEqual(self.post("count", {"query": "port:443"}).status_code, 503)

    def test_token_search_uses_meili_without_structured_rewriting(self):
        """No date/substring promise for free text and preserve upstream ranking."""
        self.authorize()
        with patch.object(api.client, "index") as index:
            index.return_value.search.return_value = {
                "hits": [{"id": "a"}, {"id": "b"}]
            }
            result = self.post(
                "token_search", {"query": "Hello world", "limit": 2, "offset": 4}
            )
            self.assertEqual(result.status_code, 200)
            index.return_value.search.assert_called_once_with(
                "Hello world", {"limit": 2, "offset": 4}
            )
            self.assertEqual(result.json["result"]["next_offset"], 6)
            self.assertEqual(
                self.post("token_search", {"query": "hello", "from_ts": 1}).status_code,
                400,
            )

    def test_ip_scope_matches_web_group_and_reads_only_selected_page(self):
        """IPv6, overlap bounds and missing documents retain precise provenance."""
        self.authorize()
        backend = Mock()
        backend.get_timestamp_for_ip.return_value = {
            "direct": {"first_seen": 100, "last_seen": 250},
            "host": {"first_seen": 50, "last_seen": 400},
            "old": {"first_seen": 10, "last_seen": 20},
        }
        backend.get_requested_hostnames_for_uids.return_value = {
            "host": ["example.org"],
            "old": ["example.org"],
        }
        backend.r.smembers.return_value = {"proto:http"}
        backend.r.pipeline.return_value.execute.return_value = [None] * 3
        with patch.object(api, "KVrocksIndexer", return_value=backend), patch.object(
            api.client, "index"
        ), patch.object(
            KVSearchView,
            "load_meili_document",
            return_value=(None, "document_not_found", "ignored"),
        ) as load:
            result = self.post(
                "show_ip",
                {
                    "ip": "2001:db8::1",
                    "hostname": "example.org",
                    "from_ts": 100,
                    "to_ts": 300,
                },
            )
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json["result"]["total"], 1)
            self.assertEqual(result.json["result"]["observations"][0]["uid"], "host")
            self.assertEqual(load.call_args.args[1], "host")
            load.reset_mock()
            direct = self.post("show_ip", {"ip": "8.8.8.8"})
            self.assertEqual(direct.json["result"]["observations"][0]["uid"], "direct")
            self.assertEqual(load.call_args.args[1], "direct")
            self.assertEqual(
                self.post(
                    "show_ip", {"ip": "8.8.8.8", "hostname": "absent.example"}
                ).status_code,
                404,
            )
        for ip in ("8.8.8.8/24", "bad", "fe80::1%eth0"):
            self.assertEqual(self.post("show_ip", {"ip": ip}).status_code, 400)
        self.assertEqual(
            IPDetailView.observation_scope(backend, "8.8.8.8")[2], ["direct"]
        )
        backend.get_timestamp_for_ip.return_value = {"min_seen": None, "max_seen": None}
        backend.get_requested_hostnames_for_uids.return_value = {}
        with patch.object(api, "KVrocksIndexer", return_value=backend):
            self.assertEqual(self.post("show_ip", {"ip": "1.1.1.1"}).status_code, 404)

    def test_catalogues_include_all_namespaces_and_header_capabilities(self):
        """Configured tags need not be observed; headers distinguish value collection."""
        self.authorize()
        with patch.object(
            KVSearchView,
            "_collect_rule_tags",
            return_value=["lang:php", "type:router", "vendor:example"],
        ):
            result = self.post("tags", {"prefix": "lang:", "limit": 1}).json["result"]
            self.assertEqual(
                result["tags"], [{"tag": "lang:php", "query": "tag:lang:php"}]
            )
            self.assertIsNone(result["next_offset"])
        with patch.object(api.db.session, "query") as query:
            rows = (
                query.return_value.filter.return_value.order_by.return_value.offset.return_value.limit.return_value
            )
            rows.all.return_value = [
                SimpleNamespace(header_name="server", collect_value=False),
                SimpleNamespace(header_name="x-powered-by", collect_value=True),
            ]
            result = self.post("headers", {}).json["result"]["headers"]
            self.assertIsNone(result[0]["value_query_prefix"])
            self.assertEqual(
                result[1]["value_query_prefix"], "http_headval:x-powered-by:"
            )
        help_result = self.client.get("/api/v1/discovery/search_help").json["result"]
        self.assertEqual(
            set(help_result["keywords"]),
            set(KVSearchView.search_keywords()) | {"since", "http_headval", "limit"},
        )

    def test_async_page_poll_is_independent_idempotent_and_owner_bound(self):
        """One execution, including a real worker thread and a paged continuation."""
        self.authorize()
        jobs = api.discovery_search
        started, finish = Event(), Event()
        first = self.page({"192.0.2.1": ["uid"]})

        def slow_page(*_args, **_kwargs):
            started.set()
            if not finish.wait(5):
                raise AssertionError("Submission or polling waited for the worker")
            return first.copy()

        with patch.object(
            jobs, "_storage", return_value=self._job_storage()
        ), patch.object(api, "KVrocksIndexer"), patch.object(
            KVSearchView, "execute_search_page", side_effect=slow_page
        ) as execute:
            # Occupy one slot. The async page takes the other.
            with api.compute_slot():
                try:
                    query = "port:443 AND tag:proto:tls AND fqdn_requested.lk:. since:1 limit:15"
                    ack = self.post(
                        "search", {"query": query, "limit": 15, "async": True}
                    )
                    self.assertEqual(ack.status_code, 200, ack.json)
                    job = ack.json["result"]
                    self.assertEqual(job["status"], "queued")
                    self.assertTrue(started.wait(2))
                    handle = {"search_id": job["search_id"]}
                    self._check_busy_readers(handle)
                finally:
                    finish.set()
                    jobs.PENDING.join()
            done = self.post("search", handle).json["result"]
            self.assertEqual(done["status"], "done")
            self.assertEqual(done["page"]["results"], first["results"])
            self.assertEqual(self.post("search", handle).json["result"], done)
            execute.assert_called_once()
            args = execute.call_args
            self.assertEqual((args.args[0], args.kwargs["limit"]), (query, 15))
            execute.side_effect = None
            execute.return_value = self.page(more=False)
            next_ack = self.post(
                "search",
                {"async": True, "cursor": done["page"]["next_cursor"], "limit": 4},
            )
            jobs.PENDING.join()
            next_page = self.post(
                "search", {"search_id": next_ack.json["result"]["search_id"]}
            )
            self.assertIsNone(next_page.json["result"]["page"]["next_cursor"])
            self.assertEqual(execute.call_args.args, args.args)
            self.assertEqual(execute.call_args.kwargs["seen_ips"], ["192.0.2.1"])
            self.assertEqual(execute.call_args.kwargs["limit"], 4)

    def test_short_async_search_completes_while_long_search_is_running(self):
        """A blocked page leaves the second compute slot available to another MCP call."""
        self.authorize()
        jobs = api.discovery_search
        started, release = Event(), Event()
        short = "tag:proto:tls and port:443 since:1 limit:15"

        def page(query, *_args, **_kwargs):
            if query != short:
                started.set()
                if not release.wait(5):
                    raise AssertionError("Long query did not overlap short query")
            return self.page(more=False)

        with patch.object(
            jobs, "_storage", return_value=self._job_storage()
        ), patch.object(api, "KVrocksIndexer"), patch.object(
            KVSearchView, "execute_search_page", side_effect=page
        ) as execute:
            try:
                slow = self.post(
                    "search", {"query": "fqdn_requested.lk:.", "async": True}
                ).json["result"]
                self.assertTrue(started.wait(2))
                fast = self.post("search", {"query": short, "async": True}).json[
                    "result"
                ]
                timeout = time.monotonic() + 2
                while time.monotonic() < timeout:
                    result = self.post("search", {"search_id": fast["search_id"]}).json[
                        "result"
                    ]
                    if result["status"] == "done":
                        break
                    time.sleep(0.01)
                self.assertEqual(result["status"], "done")
                self.assertEqual(
                    self.post("search", {"search_id": slow["search_id"]}).json[
                        "result"
                    ]["status"],
                    "running",
                )
            finally:
                release.set()
                jobs.PENDING.join()
            self.assertEqual(execute.call_count, 2)

    @staticmethod
    def _job_storage():
        """Share job state across independent request and worker threads."""
        raw = Mock()
        stored = {}
        raw.set.side_effect = (
            lambda key, value, **_kw: stored.update({key: value}) or True
        )
        raw.get.side_effect = stored.get
        return raw

    def _check_busy_readers(self, handle):
        """Control calls still work while the two compute slots are occupied."""
        for _ in range(2):
            running = self.post("search", handle).json["result"]
            self.assertEqual(running["status"], "running")
            self.assertGreater(running["retry_after_seconds"], 0)
        busy = self.post("search", {"query": "port:80"})
        self.assertEqual((busy.status_code, busy.json["code"]), (503, "discovery_busy"))
        self.assertEqual(
            self.client.get("/api/v1/discovery/search_help").status_code,
            200,
        )
        self.owner.id += 1
        self.assertEqual(self.post("search", handle).status_code, 410)
        self.owner.id -= 1
        self.assertEqual(self.post("search", {**handle, "limit": 1}).status_code, 400)
        with patch.object(
            api, "read_count", return_value={"status": "done", "count": 1}
        ):
            count = self.post("count", {"count_id": "f" * 32})
            self.assertEqual(count.json["result"]["count"], 1)

    def test_async_admission_permission_and_codes(self):
        """Reject invalid requests early; distinguish queue saturation and lost storage."""
        self.authorize()
        jobs = api.discovery_search
        with patch.object(jobs, "submit", return_value=None) as submit:
            for data in (
                {"async": 1, "query": "port:443"},
                {"async": True, "query": "("},
                {"search_id": "bad"},
            ):
                self.assertEqual(self.post("search", data).status_code, 400)
            submit.assert_not_called()
            busy = self.post("search", {"async": True, "query": "port:443"})
            self.assertEqual((busy.status_code, busy.json["code"]), (429, "queue_full"))
            self.assertIn("Retry-After", busy.headers)
        with patch.object(jobs, "poll", side_effect=RuntimeError("secret")):
            failed = self.post("search", {"search_id": "1" * 32})
            self.assertEqual(
                (failed.status_code, failed.json["code"]), (503, "backend_unavailable")
            )
            self.assertNotIn("secret", failed.get_data(as_text=True))
        with patch.object(jobs, "poll", return_value={"status": "expired"}):
            self.assertEqual(
                self.post("search", {"search_id": "1" * 32}).json["status"], "expired"
            )
        with patch.object(jobs, "poll", return_value=None):
            expired = self.post("search", {"search_id": "1" * 32})
            self.assertEqual(
                (expired.status_code, expired.json["code"]), (410, "search_expired")
            )

    def test_budgets_fail_explicitly_and_backend_errors_are_redacted(self):
        """Never convert backend failure/truncation into a successful empty result."""
        self.authorize()
        with patch.object(
            KVSearchView,
            "execute_search_page",
            side_effect=RuntimeError("secret password"),
        ):
            response = self.post("search", {"query": "port:80"})
        self.assertEqual(response.status_code, 503)
        self.assertNotIn("secret", response.get_data(as_text=True))
        with patch.object(api, "MAX_REQUEST_BYTES", 10):
            self.assertEqual(self.post("search", {"query": "port:80"}).status_code, 413)
        with patch.object(api, "MAX_RESPONSE_BYTES", 10):
            self.assertEqual(
                self.client.get("/api/v1/discovery/search_help").status_code, 413
            )
        with patch.object(api, "SLOTS") as slots:
            slots.acquire.return_value = False
            self.assertEqual(
                self.client.get("/api/v1/discovery/search_help").status_code, 200
            )


if __name__ == "__main__":
    unittest.main()
