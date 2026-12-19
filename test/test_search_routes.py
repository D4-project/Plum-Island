"""Exercise Search Scans over HTTP, from synthetic raw JSON to UI responses."""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
from test.search_fixtures import (
    ISSUER,
    NEIGHBOR,
    SUBJECT,
    V6,
    WEB,
    SearchStore,
    activate,
    bulk_observations,
    certificate,
    ingest,
    observation,
    sample_observations,
)
from test.test_ro_navigation import read_only_permissions
from test.test_search_generations import TITLE_OR_CERT

from itsdangerous import URLSafeTimedSerializer
from app import app, appbuilder, views

ROOT = "/kvsearchview"
BOUNDS = {"from_ts": 100, "to_ts": 300}
TRELLIX = {WEB: ["title"], SUBJECT: ["subject"], ISSUER: ["issuer"], V6: ["both"]}
THREE_LIKES = (
    'http_title.lk:"Portal" AND x509_subject.lk:"example.test" '
    'AND x509_issuer.lk:"Test CA"'
)
MIXED_TERMS = (
    'http_title.bg:"Example"',
    'x509_issuer.lk:"test ca"',
    "port:443",
    'http_title.lk:"portal"',
    'x509_subject.bg:"CN=www."',
    'x509_issuer_cn:"Test CA"',
)


def portal(uid, ip, at):
    """Make every text predicate match, leaving only the date to discriminate."""
    return observation(
        uid,
        ip,
        443,
        at,
        {"id": "http-title", "output": "Example Portal"},
        certificate("www.example.test", "Test CA"),
    )


class SearchRoutesTest(TestCase):  # pylint: disable=too-many-public-methods
    """Drive the registered Flask routes with the installed read-only permissions."""

    store_factory = SearchStore

    def setUp(self):
        self.store = self.store_factory()
        self.generation = uuid4().hex
        activate(self.store, self.generation)
        self.enterContext(
            patch(
                "requests.sessions.Session.send",
                side_effect=AssertionError("Unexpected HTTP request"),
            )
        )
        self.owner = SimpleNamespace(id=71)
        permissions = read_only_permissions()
        self.enterContext(patch("redis.Redis", return_value=self.store))
        self.enterContext(
            patch("app.utils.index_activity.monitor_for", return_value=None)
        )
        self.enterContext(patch.object(views, "current_user", self.owner))
        self.enterContext(patch.object(views, "SEARCH_SESSION_STATES", {}))
        self.enterContext(
            patch.object(views.KVSearchView, "_tag_catalogue_cache", None)
        )
        self.enterContext(
            patch.object(
                appbuilder.sm,
                "has_access",
                side_effect=lambda permission, view: (permission, view) in permissions,
            )
        )
        self.client = app.test_client()
        ingest(self.store, sample_observations())

    def page(self, query="", **params):
        """Check both the HTTP status and the search-level success flag."""
        response = self.client.get(
            ROOT + "/query", query_string={"q": query, **BOUNDS, **params}
        )
        self.assertEqual(response.status_code, 200)
        page = response.get_json()
        self.assertTrue(page["status"], page.get("msg_error"))
        self.assertEqual(page["pagination"]["returned"], len(page["results"]))
        return page

    def export(self, query, **params):
        """The download is a sorted, distinct list, one IP per line."""
        response = self.client.get(
            ROOT + "/export", query_string={"q": query, **BOUNDS, **params}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "text/plain")
        return response.get_data(as_text=True).splitlines()

    def post(self, endpoint, **payload):
        """Send a session-bound CSRF token as the browser does."""
        with self.client.session_transaction() as session:
            session["csrf_token"] = "search-fixture"
        secret = app.config.get("WTF_CSRF_SECRET_KEY") or app.secret_key
        token = URLSafeTimedSerializer(secret, salt="wtf-csrf-token").dumps(
            "search-fixture"
        )
        response = self.client.post(
            ROOT + "/" + endpoint,
            json={**BOUNDS, **payload},
            headers={"X-CSRFToken": token},
        )
        self.assertEqual(
            response.status_code, 200, response.get_data(as_text=True)[:300]
        )
        return response.get_json()

    def test_search_page_and_catalogue(self):
        """Render the real form and read the observed tags from the same index."""
        response = self.client.get(ROOT + "/search")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"/kvsearchview/query", response.data)
        with patch.object(views.KVSearchView, "_collect_rule_tags", return_value=[]):
            suggestions = self.client.get(
                ROOT + "/tag_suggest", query_string={"term": "tag:proto:t"}
            )
        self.assertEqual(suggestions.status_code, 200)
        self.assertIn(
            "tag:proto:tls",
            [item["value"] for item in suggestions.get_json()["suggestions"]],
        )

    def test_query_and_export_matrix(self):
        """Hand-written expectations must not be derived from the query engine."""
        cases = {
            TITLE_OR_CERT: TRELLIX,
            f"({TITLE_OR_CERT}) AND port:443": {
                WEB: ["title"],
                SUBJECT: ["subject"],
                V6: ["both"],
            },
            f"({TITLE_OR_CERT}) AND NOT tag:proto:tls": {WEB: ["title"]},
            'http_title:"ADMIN trellix console"': {WEB: ["title"]},
            'http_title:"trellix"': {V6: ["both"]},
            "http_title.bg:trellix": {V6: ["both"]},
            "http_title.like:trellix": {WEB: ["title"], V6: ["both"]},
            'x509_subject.lk:"TRELLIX"': {SUBJECT: ["subject"]},
            'x509_issuer.begin:"CN=Trellix"': {ISSUER: ["issuer"], V6: ["both"]},
            'x509_issuer_cn:"trellix ca"': {ISSUER: ["issuer"], V6: ["both"]},
            'x509_subject_cn:"Trellix Appliance"': {SUBJECT: ["subject"]},
            "x509_md5:" + "c3" * 16: {SUBJECT: ["subject"]},
            "x509_sha1:" + "d4" * 20: {SUBJECT: ["subject"]},
            "x509_sha256:" + "e5" * 32: {SUBJECT: ["subject"]},
            "x509_san.lk:alias.example.com": {SUBJECT: ["subject"]},
            "fqdn:alias.example.com": {SUBJECT: ["subject"]},
            "fqdn_requested:alias.example.com": {},
            "domain:example.com": {SUBJECT: ["subject"]},
            "host:alias": {SUBJECT: ["subject"]},
            "tld:com": {SUBJECT: ["subject"]},
            "http_favicon_path:/img/favicon.ico": {WEB: ["title"]},
            "http_favicon_mmhash:-54321": {WEB: ["title"]},
            "http_favicon_md5:" + "a1" * 16: {WEB: ["title"]},
            "http_favicon_sha256:" + "b2" * 32: {WEB: ["title"]},
            "http_cookiename:exampleid": {WEB: ["title"]},
            "http_etag.lk:revision-9": {WEB: ["title"]},
            "http_headval:server.bg:nginx": {WEB: ["title"]},
            'http_header:x-test http_headval:x-test.lk:"build:42"': {WEB: ["title"]},
            'http_headval:server.lk:"build:42"': {},
            "http_server.bg:NGINX AND NOT port:22": {WEB: ["title"]},
            "tag:product:nginx AND NOT tag:proto:ssh": {WEB: ["title"]},
            "tag:product:nginx tag:proto:ssh": {},
            "port:22 http_server.lk:nginx": {},
            "port:22": {WEB: ["ssh"]},
            "service:ssh": {WEB: ["ssh"]},
            'banner.bg:"ssh-2.0"': {WEB: ["ssh"]},
            "port:443 AND NOT engine:masscan": {
                WEB: ["title"],
                SUBJECT: ["subject"],
                V6: ["both"],
            },
            "engine:nmap port:22": {WEB: ["ssh"]},
            "engine:masscan AND nodata": {V6: ["empty"], NEIGHBOR: ["neighbor"]},
            "nodata:25": {V6: ["empty"]},
            "net:93.184.216.0/24 port:443": {WEB: ["title"], SUBJECT: ["subject"]},
            "net:93.184.216.34/32": {WEB: ["ssh", "title"]},
            f"ip:{V6}": {V6: ["both", "empty"]},
            f"ip:{V6} AND port:443": {V6: ["both"]},
            f"ip:{V6} AND engine:masscan port:443": {},
            "ptr:old.example.org": {WEB: ["ssh"]},
            "lastptr:new.example.org": {WEB: ["ssh", "title"]},
            "fqdn_requested:new.example.org": {},
            "domain_requested:example.org AND tag:proto:tls": {
                SUBJECT: ["subject"],
                V6: ["both"],
            },
            "fqdn_requested:www.example.org OR fqdn_requested:app.example.org": {
                WEB: ["title"],
                SUBJECT: ["subject"],
            },
            "http_title.lk:missing": {},
        }
        # Require a positive HTTP example for every public field. Header values
        # have their own grammar and are not listed by search_keywords().
        covered = {
            q.partition(":")[0].partition(".")[0] for q, hits in cases.items() if hits
        }
        self.assertFalse(
            (set(views.KVSearchView.search_keywords()) | {"http_headval"}) - covered
        )
        for query, expected in cases.items():
            with self.subTest(query=query):
                page = self.page(query)
                self.assertEqual(
                    {ip: sorted(uids) for ip, uids in page["results"].items()}, expected
                )
                self.assertEqual(set(page["timestamps"]), set(expected))
                self.assertFalse(page["pagination"]["has_more"])
                self.assertEqual(self.export(query), sorted(expected))

    def test_debug_is_observational(self):
        """Keep debug results equivalent and diagnostics local to this request."""
        debug = self.page(TITLE_OR_CERT + " debug")
        normal = self.page(TITLE_OR_CERT)
        self.assertEqual(normal["results"], TRELLIX)
        for key in (
            "results",
            "timestamps",
            "requested_hostnames",
            "pagination",
            "time_range",
        ):
            self.assertEqual(normal[key], debug[key])
        self.assertNotIn("debug", normal)
        self.assertEqual(debug["debug"]["counts"]["returned_ips"], 4)
        self.assertGreater(debug["debug"]["kvrocks"]["pipeline_executions"], 0)

    def test_debug_reports_adaptive_reads(self):
        """A narrow exact seed lets both a broad set and a certificate use UID reads."""
        query = "x509_subject.lk:v6 AND port:443 AND fqdn_requested:v6.example.org"
        page = self.page(query + " debug")
        self.assertEqual(page["results"], {V6: ["both"]})
        debug = page["debug"]
        steps = debug["planner"]["steps"]
        self.assertEqual(
            [step["strategy"] for step in steps],
            ["smembers", "smismember", "uid_values"],
        )
        self.assertNotIn("SCAN", debug["kvrocks"]["commands"])
        for step in steps:
            self.assertGreaterEqual(step["elapsed_ms"], 0)
            self.assertGreater(step["commands"], 0)
            self.assertGreater(step["pipelines"], 0)
            self.assertEqual(step["matched_uids"], 1)

    def test_enrichment_and_expansion(self):
        """Enrichment is IP-wide, but expanded rows and ports must match the query."""
        page = self.page(TITLE_OR_CERT)
        self.assertEqual(page["requested_hostnames"]["title"], ["www.example.org"])
        ips = list(page["results"])
        data = self.post("tags", ips=ips, query=TITLE_OR_CERT)
        self.assertEqual(
            data["matching_ports_by_ip"],
            {WEB: [443], SUBJECT: [443], ISSUER: [8443], V6: [443]},
        )
        self.assertEqual(data["ptr_hostnames_by_ip"][WEB], ["new.example.org"])
        self.assertEqual(data["requested_hostnames_by_ip"][V6], ["v6.example.org"])
        self.assertEqual(data["tags_by_ip"][SUBJECT], ["proto:tls"])
        self.assertEqual(
            data["tags_by_ip"][WEB], ["product:nginx", "proto:http", "proto:ssh"]
        )
        self.assertEqual(
            data["timestamps_by_ip"][WEB], {"min_seen": 110, "max_seen": 290}
        )
        expanded = self.post("expand_ips", ips=ips, query=TITLE_OR_CERT)
        self.assertEqual(expanded["results"], TRELLIX)
        self.assertEqual(
            expanded["uid_timestamps"][WEB],
            {"title": {"first_seen": 290, "last_seen": 290}},
        )
        self.assertEqual(
            expanded["timestamps"][WEB], {"min_seen": 290, "max_seen": 290}
        )

    def next_page(self, page, **params):
        """Continue through the opaque server session, omitting the original query."""
        self.assertTrue(page["pagination"]["has_more"])
        return self.page(
            search_id=page["search_id"],
            cursor_ts=page["pagination"]["next_cursor"],
            **params,
        )

    def test_large_tie_continuation_and_total_limit(self):
        """No row loss at the default page size, including a tie larger than 100."""
        ingest(self.store, bulk_observations(137))
        # Above 128 candidates the substring planner can use the catalogue.
        self.assertEqual(self.page(TITLE_OR_CERT)["results"], TRELLIX)
        ordered = sorted(f"93.184.218.{n}" for n in range(1, 138))
        query = 'http_title.lk:"synthetic page" AND port:8080'
        page = self.page(query)
        self.assertEqual(page["uid_count"], 145)
        self.assertEqual(page["ip_count"], 143)
        self.assertEqual(sorted(page["results"]), ordered[:100])
        self.assertEqual(page["pagination"]["next_cursor"], 300)
        end = self.next_page(page)
        self.assertEqual(sorted(end["results"]), ordered[100:])
        self.assertEqual(end["pagination"]["shown"], 137)
        self.assertFalse(end["pagination"]["has_more"])
        self.assertEqual(self.export(query), ordered)

        limited = query + " limit:105"
        first = self.page(limited)
        self.assertEqual(first["results"], page["results"])
        last = self.next_page(first)
        self.assertEqual(sorted(last["results"]), ordered[100:105])
        self.assertEqual(last["pagination"]["result_limit"], 105)
        self.assertEqual(last["pagination"]["shown"], 105)
        self.assertFalse(last["pagination"]["has_more"])
        self.assertIsNone(last["pagination"]["next_cursor"])
        self.assertEqual(self.export(limited), ordered[:105])

    def test_multiple_uids_per_ip_count_once_towards_limit(self):
        """Older matches on an already selected IP must survive the total cap."""
        query = "(port:443 OR port:22) limit:2"
        first = self.page(query, limit=1)
        self.assertEqual(list(first["results"]), [WEB])
        self.assertCountEqual(first["results"][WEB], ["ssh", "title"])
        self.assertEqual(first["pagination"]["shown"], 1)
        last = self.next_page(first, limit=1)
        self.assertEqual(last["results"], {SUBJECT: ["subject"]})
        self.assertFalse(last["pagination"]["has_more"])
        self.assertEqual(self.export(query), sorted([WEB, SUBJECT]))

    def test_frozen_since_and_window_boundaries(self):
        """since:1 includes both UTC calendar days, newest first, once per IP."""
        start = 1735689600  # 2025-01-01 00:00:00 UTC
        midnight = start + 86400
        end = midnight + 86399
        ingest(
            self.store,
            [
                observation("before", NEIGHBOR, 80, start - 1),
                observation("lower", WEB, 80, start),
                observation("previous", SUBJECT, 80, midnight - 1),
                observation("today", SUBJECT, 80, midnight),
                observation("upper", ISSUER, 80, end),
                observation("after", V6, 80, end + 1),
            ],
        )
        with patch.object(views, "datetime", wraps=datetime) as clock:
            clock.now.return_value = datetime(2025, 1, 2, 12, tzinfo=timezone.utc)
            first = self.page("port:80 AND since:1", from_ts=None, to_ts=None)
        self.assertEqual(first["time_range"]["from_ts"], start)
        self.assertEqual(first["time_range"]["to_ts"], end)
        self.assertEqual(first["results"], {ISSUER: ["upper"], SUBJECT: ["today"]})
        self.assertEqual(first["pagination"]["next_cursor"], midnight - 1)
        last = self.next_page(first)
        self.assertEqual(last["results"], {WEB: ["lower"]})
        self.assertEqual(last["pagination"]["shown"], 3)
        self.assertFalse(last["pagination"]["has_more"])

    def test_three_likes_with_explicit_timestamps(self):
        """Only matching UIDs inside the inclusive window may contribute to an IP."""
        ingest(self.store, bulk_observations(137))
        ingest(
            self.store,
            [
                portal("early", WEB, 99),
                portal("lower", WEB, 100),
                portal("upper", V6, 300),
                portal("late", V6, 301),
                portal("moved", SUBJECT, 200),
            ],
        )
        ingest(self.store, [portal("moved", SUBJECT, 301)])
        for suffix in ("", " AND port:443", " limit:2"):
            with self.subTest(suffix=suffix):
                page = self.page(THREE_LIKES + suffix + " debug")
                self.assertEqual(page["debug"]["window"], BOUNDS)
                self.assertEqual(page["results"], {WEB: ["lower"], V6: ["upper"]})
                self.assertEqual(page["timestamps"][WEB]["max_seen"], 100)
                self.assertEqual(page["timestamps"][V6]["max_seen"], 300)
        # Exports use interval overlap. The replay still overlaps [100, 300].
        self.assertEqual(self.export(THREE_LIKES), sorted([WEB, SUBJECT, V6]))

    def test_mixed_terms_across_lengths_and_orders(self):
        """Check each predicate matters, even after reordering or narrowing the scope."""
        ingest(self.store, bulk_observations(137))
        ingest(self.store, [portal("match", V6, 250), portal("old", WEB, 99)])
        expected = {V6: ["match"]}
        for size in range(1, len(MIXED_TERMS) + 1):
            terms = MIXED_TERMS[:size]
            for order in dict.fromkeys((terms, terms[::-1])):
                query = " AND ".join(order)
                with self.subTest(query=query):
                    self.assertEqual(self.page(query + " debug")["results"], expected)
                    self.assertEqual(self.export(query), [V6])

        # A match for the wrong port on the same IP must not complete the AND.
        misses = (
            "http_title.bg:portal",
            "x509_issuer.lk:trellix",
            "port:25",
            "http_title.lk:admin",
            "x509_subject.bg:www",
            'x509_issuer_cn:"Trellix CA"',
        )
        for index, replacement in enumerate(misses):
            terms = list(MIXED_TERMS)
            terms[index] = replacement
            query = " AND ".join(terms)
            with self.subTest(query=query):
                self.assertEqual(self.page(query)["results"], {})

    def test_mixed_groups_and_header_fallback(self):
        """Keep both OR branches when a header predicate needs the legacy matcher."""
        ingest(self.store, [portal("match", V6, 250)])
        mixed = " AND ".join(MIXED_TERMS)
        header = "http_header:x-test AND http_headval:x-test.lk:build AND http_title.bg:admin"
        query = f"({mixed}) OR ({header})"
        for suffix, expected in (
            ("", {WEB: ["title"], V6: ["match"]}),
            (" AND NOT http_title.lk:trellix", {V6: ["match"]}),
        ):
            with self.subTest(suffix=suffix):
                self.assertEqual(self.page(query + suffix)["results"], expected)
                self.assertEqual(self.export(query + suffix), sorted(expected))

    def test_substrings_with_since_and_continuation(self):
        """Keep the original UTC range across midnight, including with a total cap."""
        start = 1735689600  # 2025-01-01 00:00:00 UTC
        midnight = start + 86400
        end = midnight + 86399
        ingest(
            self.store,
            [
                portal("early", NEIGHBOR, start - 1),
                portal("lower", WEB, start),
                portal("upper", V6, end),
                portal("late", SUBJECT, end + 1),
            ],
        )
        mixed = " AND ".join(MIXED_TERMS)
        for query in (THREE_LIKES, THREE_LIKES + " limit:2", mixed, mixed + " limit:2"):
            with self.subTest(query=query), patch.object(
                views, "datetime", wraps=datetime
            ) as clock:
                clock.now.return_value = datetime(2025, 1, 2, 12, tzinfo=timezone.utc)
                first = self.page(
                    query + " AND since:1 debug",
                    from_ts=None,
                    to_ts=None,
                )
                self.assertEqual(first["results"], {V6: ["upper"]})
                self.assertEqual(
                    first["debug"]["window"], {"from_ts": midnight, "to_ts": end}
                )
                clock.now.return_value = datetime(2025, 1, 3, 1, tzinfo=timezone.utc)
                last = self.next_page(first)
                self.assertEqual(last["results"], {WEB: ["lower"]})
                self.assertEqual(
                    last["debug"]["window"], {"from_ts": start, "to_ts": midnight - 1}
                )
                self.assertFalse(last["pagination"]["has_more"])

    def test_empty_window_can_continue(self):
        """The browser must be able to advance even if the latest day is empty."""
        first = self.page(TITLE_OR_CERT, to_ts=86700)
        self.assertEqual(first["results"], {})
        self.assertEqual(first["pagination"]["next_cursor"], 300)
        second = self.next_page(first)
        self.assertEqual(second["results"], TRELLIX)
        self.assertFalse(second["pagination"]["has_more"])

    def test_observation_interval_and_replay(self):
        """An overlapping interval can be exported outside its last-seen window."""
        ingest(
            self.store,
            [
                observation("span", WEB, 9000, 350),
                observation("span", WEB, 9000, 50),
            ],
        )
        ingest(self.store, [observation("span", WEB, 9000, 350)])
        self.assertEqual(self.page("port:9000")["results"], {})
        self.assertEqual(self.export("port:9000"), [WEB])
        page = self.page("port:9000", to_ts=350)
        self.assertEqual(page["results"], {WEB: ["span"]})
        self.assertEqual(
            page["timestamps"][WEB]["span"], {"first_seen": 50, "last_seen": 350}
        )
        expanded = self.post("expand_ips", ips=[WEB], query="port:9000")
        self.assertEqual(expanded["results"], page["results"])

    def test_shared_uid_keeps_requested_names_and_dates_separate(self):
        """A later request for B must not move A into B's time window."""
        a, b = "one.example.org", "two.example.org"
        ingest(self.store, [observation("shared", WEB, 8081, 120, hostname=a)])
        ingest(self.store, [observation("shared", WEB, 8081, 210, hostname=b)])
        query = f"fqdn_requested:{a} AND port:8081"
        for suffix in ("", " limit:1"):
            with self.subTest(suffix=suffix):
                first = self.page(query + suffix, to_ts=120)
                self.assertEqual(first["results"], {WEB: ["shared"]})
                self.assertEqual(first["requested_hostnames"], {"shared": [a]})
                self.assertEqual(first["timestamps"][WEB]["max_seen"], 120)
                self.assertEqual(self.page(query + suffix, from_ts=121)["results"], {})
                self.assertEqual(self.export(query + suffix, from_ts=121), [])
        second = self.page(f"fqdn_requested:{b} AND port:8081", from_ts=121)
        self.assertEqual(second["results"], {WEB: ["shared"]})
        self.assertEqual(second["requested_hostnames"], {"shared": [b]})
        self.assertEqual(second["timestamps"][WEB]["min_seen"], 210)
        self.assertEqual(self.page(f"{query} AND fqdn_requested:{b}")["results"], {})

    def test_reader_generation_pinned_on_continuation(self):
        """An active-index switch must only affect newly submitted searches."""
        first = self.page(TITLE_OR_CERT, limit=2)
        self.assertEqual(first["results"], {WEB: ["title"], SUBJECT: ["subject"]})
        session = views.SEARCH_SESSION_STATES[first["search_id"]]
        self.assertEqual(session["generation"], self.generation)
        activate(self.store, uuid4().hex)
        self.assertEqual(self.page(TITLE_OR_CERT)["results"], {})
        last = self.next_page(first, q="port:22", from_ts=299, limit=2)
        self.assertEqual(last["results"], {ISSUER: ["issuer"], V6: ["both"]})
        self.assertEqual(last["search_id"], first["search_id"])
        self.assertFalse(last["pagination"]["has_more"])

    def test_owner_and_expiration(self):
        """Deny another reader and expire sessions without starting a new query."""
        first = self.page(TITLE_OR_CERT, limit=1)
        key = first["search_id"]
        params = {"search_id": key, "cursor_ts": first["pagination"]["next_cursor"]}
        with patch.object(self.owner, "id", 72):
            denied = self.client.get(ROOT + "/query", query_string=params)
        self.assertEqual(denied.status_code, 403)
        self.assertFalse(denied.get_json()["status"])
        self.assertEqual(views.SEARCH_SESSION_STATES[key]["seen_ips"], [WEB])
        views.SEARCH_SESSION_STATES[key]["updated_ts"] = 0
        with app.app_context():
            views.KVSearchView.cleanup_expired_search_sessions()
        expired = self.client.get(ROOT + "/query", query_string=params)
        self.assertEqual(expired.status_code, 410)
        self.assertFalse(expired.get_json()["status"])
        self.assertFalse(views.SEARCH_SESSION_STATES)

    def test_invalid_queries_cannot_start_a_session(self):
        """Never widen a malformed filter to all IPs or return a download."""
        for query in (
            "port:443 AND",
            "(port:443 OR port:22",
            "port:443 OR since:1",
            "NOT port:22",
            "engine:other",
            "tag.lk:tls",
            "nodata:65536",
            "unknown:value",
            "port:443 limit:0",
            "port:443 limit:1 limit:2",
            'http_title.lk:"unterminated',
        ):
            with self.subTest(query=query):
                params = {"q": query, **BOUNDS}
                page = self.client.get(ROOT + "/query", query_string=params).get_json()
                self.assertFalse(page["status"])
                self.assertEqual(page["results"], {})
                self.assertTrue(page["msg_error"])
                response = self.client.get(ROOT + "/export", query_string=params)
                self.assertEqual(response.status_code, 400)
        self.assertFalse(views.SEARCH_SESSION_STATES)
