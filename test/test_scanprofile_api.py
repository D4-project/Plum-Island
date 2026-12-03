"""Exercise the profile REST contract in a private Flask app with no scheduler."""

import importlib.util
import json
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch

from app import apis
from app.models import Bots, Ports, Protos, ScanProfiles
from flask import Flask
from flask_appbuilder import SQLA, AppBuilder
from sqlalchemy.exc import IntegrityError


class ProfileApiFixture(unittest.TestCase):
    """Run real JWT and database checks against a disposable SQLite database."""

    def configure_catalogue(self):
        """Register routes before the first request reaches the fixture app."""
        self.builder.add_api(apis.ScanProfilesApi)

    def database_uri(self):
        """Use an isolated in-memory database for sequential requests."""
        return "sqlite://"

    def setUp(self):
        """Create isolated state for the regression checks."""
        self.app = Flask(__name__)
        self.app.config.update(
            SECRET_KEY="isolated-test-key-for-jwt-0123456789",
            SQLALCHEMY_DATABASE_URI=self.database_uri(),
            SQLALCHEMY_TRACK_MODIFICATIONS=False,
            WTF_CSRF_ENABLED=False,
        )
        self.enterContext(self.app.app_context())
        self.db = SQLA(self.app)
        self.addCleanup(self.db.engine.dispose)
        self.addCleanup(self.db.session.remove)
        self.builder = AppBuilder(self.app, self.db.session)
        self.configure_catalogue()
        self.enterContext(patch.object(apis, "db", self.db))
        self.client = self.app.test_client()
        self.url = "/api/v1/scanprofiles/"
        self.admin = self.login("Admin")
        self.db.session.add(Protos(id=1, value="fixture", name="fixture"))
        self.db.session.commit()

    def login(self, role_name):
        """Create a local user and obtain a token through the actual login route."""
        sm = self.builder.sm
        role = sm.find_role(role_name) or sm.add_role(role_name)
        user = sm.add_user(
            role_name,
            "Local",
            "Test",
            role_name + "@example.invalid",
            role,
            password="local-fixture",
        )
        self.assertIsNotNone(user)
        response = self.client.post(
            "/api/v1/security/login",
            json={
                "username": role_name,
                "password": "local-fixture",
                "provider": "db",
            },
        )
        self.assertEqual(response.status_code, 200, response.json)
        return {"Authorization": "Bearer " + response.json["access_token"]}


class ProfileRestTest(ProfileApiFixture):
    """Exercise profile reads and writes through real HTTP requests."""

    def ports(self, count):
        """Seed inert catalogue records. No targets or agents exist in this app."""
        self.db.session.execute(
            Ports.__table__.insert(),
            [
                {
                    "id": i,
                    "value": i,
                    "name": "fixture",
                    "proto_id": 1,
                    "proto_to_port": str(i),
                }
                for i in range(1, count + 1)
            ],
        )
        self.db.session.commit()

    def test_search_draft_requires_a_match_and_preserves_profile_on_failure(self):
        """Both REST mutations share validation and keep old data on failure."""
        self.ports(1)
        self.app.config.update(KVROCKS_HOST="localhost", KVROCKS_PORT=6666)
        data = {"name": "draft", "port_ids": [1], "search_query": "tag:vendor:nginx"}
        with patch("app.views.first_scan_candidate", return_value=None) as probe:
            response = self.client.post(self.url, headers=self.admin, json=data)
            self.assertEqual(response.status_code, 400)
            self.assertIn("no scan candidates", response.json["message"])
            self.assertEqual(self.db.session.query(ScanProfiles).count(), 0)
            probe.return_value = (object(), "ip", "8.8.8.8", {443})
            response = self.client.post(self.url, headers=self.admin, json=data)
            self.assertEqual(response.status_code, 201)
            original = response.json["result"]
            self.assertEqual(original["search_query"], data["search_query"])

            path = self.url + str(original["id"])
            probe.side_effect = TimeoutError
            response = self.client.put(
                path, headers=self.admin, json={"name": "blocked"}
            )
            self.assertEqual(response.status_code, 503)
            self.assertEqual(
                self.client.get(path, headers=self.admin).json["result"], original
            )

            probe.reset_mock(side_effect=True)
            for query in (
                "tag:vendor:nginx since:91",
                "tag:vendor:nginx AND port:65536",
            ):
                response = self.client.put(
                    path, headers=self.admin, json={"search_query": query}
                )
                self.assertEqual(response.status_code, 400)
            probe.assert_not_called()

            for term in ("port 443", "port:443", "NOT port:22"):
                with self.subTest(term=term):
                    query = f"(fqdn_requested:a.example OR fqdn_requested:b.example) AND {term}"
                    response = self.client.put(
                        path, headers=self.admin, json={"search_query": query}
                    )
                    self.assertEqual(response.status_code, 200, response.json)
                    self.assertIn(
                        term.replace("port ", "port:"),
                        response.json["result"]["search_query"],
                    )

    def test_search_draft_can_be_saved_without_manual_ports(self):
        """Filtered source derives ports later, while target profiles need ports."""
        self.app.config.update(KVROCKS_HOST="localhost", KVROCKS_PORT=6666)
        with patch(
            "app.views.first_scan_candidate",
            return_value=(object(), "ip", "8.8.8.8", {443}),
        ) as probe:
            response = self.client.post(
                self.url,
                headers=self.admin,
                json={
                    "name": "filter only",
                    "search_query": "LIMIT:2 tag:vendor:nginx TARGET:IPv4",
                },
            )
        self.assertEqual(response.status_code, 201, response.json)
        self.assertEqual(
            response.json["result"]["search_query"],
            "tag:vendor:nginx target:ipv4 limit:2",
        )
        options = probe.call_args.kwargs["options"]
        self.assertEqual((options.kind, options.limit), ("ipv4", 2))
        self.assertEqual(response.json["result"]["port_ids"], [])
        path = self.url + str(response.json["result"]["id"])
        response = self.client.put(
            path, headers=self.admin, json={"apply_to_all": True}
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(
            self.client.get(path, headers=self.admin).json["result"]["apply_to_all"]
        )
        with patch("app.views.first_scan_candidate", side_effect=TimeoutError) as probe:
            response = self.client.put(
                path, headers=self.admin, json={"filter_enabled": False}
            )
            self.assertEqual(response.status_code, 200, response.json)
            self.assertFalse(response.json["result"]["filter_enabled"])
            probe.assert_not_called()
            response = self.client.put(
                path, headers=self.admin, json={"filter_enabled": True}
            )
            self.assertEqual(response.status_code, 503)

    def test_crud_and_rollback(self):
        """A rejected partial update preserves the entire record."""
        self.ports(2)

        def create(name):
            """Provide the create test fixture."""
            response = self.client.post(
                self.url,
                headers=self.admin,
                json={"name": name, "apply_to_all": True, "port_ids": [1]},
            )
            self.assertEqual(response.status_code, 201, response.json)
            return self.url + str(response.json["result"]["id"])

        path = create("B")
        create("A")

        def update(**fields):
            """Provide the update test fixture."""
            return self.client.put(path, headers=self.admin, json=fields)

        self.assertEqual(update(name="B2", port_ids=[2]).status_code, 200)
        before = self.client.get(path, headers=self.admin).json["result"]
        self.assertEqual(before["port_ids"], [2])
        self.assertEqual(update(name="A").status_code, 400)
        self.assertEqual(update(name="B3", port_ids=[100]).status_code, 400)
        self.assertEqual(
            self.client.get(path, headers=self.admin).json["result"], before
        )
        for page, name in [(1, "A"), (2, "B2")]:
            response = self.client.get(
                self.url,
                headers=self.admin,
                query_string={"page": page, "page_size": 1},
            )
            self.assertEqual(response.json["total"], 2)
            self.assertEqual([p["name"] for p in response.json["result"]], [name])
            self.assertNotIn("port_ids", response.json["result"][0])
            self.assertNotIn("nse_ids", response.json["result"][0])
        self.assertEqual(
            self.client.get(
                self.url + "?page_size=101", headers=self.admin
            ).status_code,
            400,
        )
        self.assertEqual(self.client.delete(path, headers=self.admin).status_code, 200)
        self.assertEqual(self.client.get(path, headers=self.admin).status_code, 404)
        self.db.session.add(ScanProfiles(name="A"))
        with self.assertRaises(IntegrityError):
            self.db.session.commit()
        self.db.session.rollback()

    def test_masscan_preferences_are_editable(self):
        """A Masscan profile is active configuration, not a paused draft."""
        self.ports(1)
        response = self.client.post(
            self.url,
            headers=self.admin,
            json={"name": "example", "apply_to_all": True, "port_ids": [1]},
        )
        self.assertEqual(response.status_code, 201)
        profile = response.json["result"]
        self.assertEqual(
            (profile["scan_tool"], profile["detect_protocol"]), ("nmap", False)
        )
        url = self.url + str(profile["id"])
        for key, value in (("scan_tool", "unknown"), ("detect_protocol", "true")):
            response = self.client.put(url, headers=self.admin, json={key: value})
            self.assertEqual(response.status_code, 400)
        response = self.client.put(
            url,
            headers=self.admin,
            json={"scan_tool": "masscan", "detect_protocol": True},
        )
        self.assertEqual(response.status_code, 400)
        self.db.session.refresh(
            self.db.session.query(ScanProfiles).filter_by(id=profile["id"]).one()
        )
        self.assertEqual(
            self.client.get(url, headers=self.admin).json["result"]["scan_tool"], "nmap"
        )
        from app.utils.timeutils import utcnow_naive

        bot = Bots(
            uid="banner-fixture",
            ip="192.0.2.1",
            country="LU",
            device_model="test",
            agent_version="test",
            system_version="test",
            has_masscan=True,
            masscan_ipv4=True,
            masscan_ip_v4="192.0.2.2",
            last_seen=utcnow_naive(),
        )
        self.db.session.add(bot)
        self.db.session.commit()
        response = self.client.put(
            url,
            headers=self.admin,
            json={"scan_tool": "masscan", "detect_protocol": True},
        )
        self.assertEqual(response.status_code, 200)
        response = self.client.put(url, headers=self.admin, json={"name": "edited"})
        self.assertEqual(response.json["result"]["scan_tool"], "masscan")
        self.assertTrue(response.json["result"]["detect_protocol"])
        bot.masscan_ip_v4 = None
        self.db.session.commit()
        response = self.client.put(url, headers=self.admin, json={"name": "blocked"})
        self.assertEqual(response.status_code, 400)
        response = self.client.put(
            url, headers=self.admin, json={"detect_protocol": False}
        )
        self.assertEqual(response.status_code, 200)
        response = self.client.put(url, headers=self.admin, json={"scan_tool": "nmap"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.delete(url, headers=self.admin).status_code, 200)

    def test_profile_forms_accept_unchecked_detection_and_preserve_inactive_fields(
        self,
    ):
        """Verify profile forms accept unchecked detection and preserve inactive fields."""
        from app import appbuilder
        from app.views import ScanprofilesView

        view = next(
            view for view in appbuilder.baseviews if isinstance(view, ScanprofilesView)
        )
        with self.app.test_request_context():
            for form_class in (view.add_form, view.edit_form):
                form = form_class()
                self.assertFalse(form.detect_protocol.data)
                self.assertTrue(form.detect_protocol.validate(form))
                view.process_form(form, False)
                self.assertNotIn("detect_protocol", form)
                self.assertIn("nses", form)
                form = form_class()
                form.scan_tool.data = "masscan"
                view.process_form(form, False)
                self.assertIn("detect_protocol", form)
                self.assertNotIn("nses", form)
                self.assertNotIn("nmap_additional_params", form)

    def test_permissions(self):
        """List-only credentials grant exactly one of the five methods."""
        role = self.builder.sm.add_role("ProfileLister")
        role.permissions = [
            self.builder.sm.find_permission_view_menu("can_list", "ScanProfilesApi")
        ]
        self.db.session.commit()
        headers = self.login("ProfileLister")
        for method, suffix in (
            ("GET", ""),
            ("POST", ""),
            ("GET", "1"),
            ("PUT", "1"),
            ("DELETE", "1"),
        ):
            self.assertIn(
                self.client.open(self.url + suffix, method=method).status_code,
                (401, 403),
            )
            response = self.client.open(
                self.url + suffix, method=method, headers=headers
            )
            self.assertEqual(
                response.status_code, 200 if (method, suffix) == ("GET", "") else 403
            )

    def test_large_json_round_trip_and_request_limit(self):
        """A large inactive catalogue association round-trips within the byte limit."""
        count = 65535
        self.ports(count)
        ids = list(range(1, count + 1))
        body = json.dumps(
            {
                "name": "Fixture",
                "apply_to_all": True,
                "scan_enabled": False,
                "port_ids": ids,
            },
            separators=(",", ":"),
        )

        def post():
            """Provide the post test fixture."""
            return self.client.post(
                self.url, headers=self.admin, data=body, content_type="application/json"
            )

        with patch.dict(self.app.config, MAX_CONTENT_LENGTH=len(body) - 1):
            self.assertEqual(post().status_code, 413)
        with patch.dict(self.app.config, MAX_CONTENT_LENGTH=len(body)):
            response = post()
        self.assertEqual(response.status_code, 201, response.json.get("message"))
        url = self.url + str(response.json["result"]["id"])
        result = self.client.get(url, headers=self.admin).json["result"]
        self.assertTrue(result["apply_to_all"])
        self.assertFalse(result["scan_enabled"])
        self.assertEqual(result["port_ids"], ids)


class ProfileNameMigrationTest(unittest.TestCase):
    """Migration 25 protects IDs and associations when resolving old duplicates."""

    def test_duplicate_diagnostics_and_rerun(self):
        """Report conflicting IDs and allow a safe retry after resolving them."""
        path = next(
            (Path(__file__).resolve().parents[1] / "webapp/sql_upd").glob("25_*.py")
        )
        spec = importlib.util.spec_from_file_location("migration25", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute(
            "CREATE TABLE scanprofiles(id INTEGER PRIMARY KEY, name TEXT NOT NULL)"
        )
        db.executemany(
            "INSERT INTO scanprofiles VALUES(?,?)", [(1, "Profile"), (2, "Profile")]
        )
        with self.assertRaisesRegex(ValueError, "1,2"):
            module.migrate(db)
        self.assertEqual(
            db.execute("SELECT count(*) FROM scanprofiles").fetchone()[0], 2
        )
        db.execute("UPDATE scanprofiles SET name='Other' WHERE id=2")
        module.migrate(db)
        module.migrate(db)
        with self.assertRaises(sqlite3.IntegrityError):
            db.execute("INSERT INTO scanprofiles VALUES(3,'Other')")
