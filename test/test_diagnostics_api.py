"""Diagnostics authentication, isolation, redaction and SDK contract."""

from contextlib import ExitStack
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from flask import g
from meilisearch.models.task import Task
from meilisearch.models.index import IndexStats
from app import app, appbuilder, db
from app import diagnostics_api as api


class DiagnosticsTest(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(
            patch.object(appbuilder.sm, "is_item_public", return_value=False)
        )

    def auth(self, admin=True, active=True):
        def verify():
            g.user = SimpleNamespace(
                id=1,
                is_active=active,
                roles=[
                    SimpleNamespace(
                        name=appbuilder.sm.auth_role_admin if admin else "User"
                    )
                ],
            )

        self.stack.enter_context(
            patch(
                "flask_appbuilder.security.decorators.verify_jwt_in_request",
                side_effect=verify,
            )
        )
        self.stack.enter_context(
            patch.object(appbuilder.sm, "has_access", return_value=True)
        )

    def test_requires_credentials(self):
        with patch.object(api, "Client") as backend:
            self.assertIn(
                self.client.get("/api/v1/diagnostics/snapshot").status_code, (401, 403)
            )
        backend.assert_not_called()

    def test_granted_non_admin_still_denied(self):
        self.auth(admin=False)
        with patch.object(api, "Client") as backend:
            self.assertEqual(
                self.client.get("/api/v1/diagnostics/snapshot").status_code, 403
            )
        backend.assert_not_called()

    def test_inactive_admin_denied(self):
        self.auth(active=False)
        self.assertEqual(
            self.client.get("/api/v1/diagnostics/snapshot").status_code, 403
        )

    def test_input_and_busy(self):
        self.auth()
        for query in (
            "?task_uid=-1",
            "?task_uid=x",
            "?url=http://evil",
            "?task_uid=1.5",
        ):
            self.assertEqual(
                self.client.get("/api/v1/diagnostics/snapshot" + query).status_code, 400
            )
        with api.SLOT:
            self.assertEqual(
                self.client.get("/api/v1/diagnostics/snapshot").status_code, 503
            )

    def test_sdk_fields_and_no_sensitive_error(self):
        task = Task(
            uid=53410,
            status="failed",
            type="documentAdditionOrUpdate",
            enqueued_at="2026-12-01T15:00:00.000Z",
            index_uid="plum",
            details={"receivedDocuments": 2500, "secret": "SECRET"},
            error={"code": "bad_request", "message": "SECRET"},
        )
        summary = api.task_summary(task)
        self.assertEqual(summary["indexUid"], "plum")
        self.assertEqual(summary["details"], {"receivedDocuments": 2500})
        self.assertNotIn("SECRET", str(summary))
        stats = IndexStats(
            number_of_documents=100, is_indexing=True, field_distribution={}
        )
        self.assertEqual(
            api.fields(stats, ("numberOfDocuments", "isIndexing")),
            {"numberOfDocuments": 100, "isIndexing": True},
        )

    def test_partial_failure_preserves_other_sections(self):
        self.auth()
        with patch.object(
            api, "ingestion", side_effect=RuntimeError("SECRET")
        ), patch.object(
            api, "indexing", return_value={"phase": "reparsing"}
        ), patch.object(
            api, "log_activity", return_value={"events": []}
        ), patch.object(
            api, "Client"
        ) as client:
            c = client.return_value
            c.health.return_value = {"status": "available"}
            c.get_version.return_value = {"pkgVersion": "1.0"}
            c.index.return_value.get_stats.return_value = {"numberOfDocuments": 100}
            c.get_tasks.return_value = SimpleNamespace(results=[])
            c.get_task.return_value = {"uid": 53410, "status": "succeeded"}
            response = self.client.get("/api/v1/diagnostics/snapshot?task_uid=53410")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            self.assertFalse(response.json["ingestion"]["ok"])
            self.assertEqual(response.json["meili_task"]["data"]["status"], "succeeded")
            self.assertNotIn("SECRET", response.get_data(as_text=True))
            c.get_task.assert_called_once_with(53410)
        self.assertTrue(api.SLOT.acquire(blocking=False))
        api.SLOT.release()

    def test_real_login_and_admin_jwt(self):
        with app.app_context():
            role = appbuilder.sm.find_role(appbuilder.sm.auth_role_admin)
            user = appbuilder.sm.find_user(
                username="diagnostics-test"
            ) or appbuilder.sm.add_user(
                "diagnostics-test",
                "Diagnostic",
                "Test",
                "diagnostics@example.invalid",
                role,
                password="test-only-password",
            )
            self.assertIsNotNone(user)
            try:
                login = self.client.post(
                    "/api/v1/security/login",
                    json={
                        "username": "diagnostics-test",
                        "password": "test-only-password",
                        "provider": "db",
                    },
                )
                self.assertEqual(login.status_code, 200)
                # Invalid input proves the real JWT passed both guards, without backend access.
                response = self.client.get(
                    "/api/v1/diagnostics/snapshot?task_uid=bad",
                    headers={"Authorization": "Bearer " + login.json["access_token"]},
                )
                self.assertEqual(response.status_code, 400)
            finally:
                db.session.delete(user)
                db.session.commit()
