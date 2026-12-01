"""Export telemetry remains observable during work and cannot break export."""

import tempfile
import unittest
from unittest.mock import patch

from app import app
from app.utils import export_telemetry as telemetry


class ExportTelemetryTest(unittest.TestCase):
    def test_running_and_completed_snapshot(self):
        with tempfile.TemporaryDirectory() as directory, app.app_context(), patch.dict(
            app.config, LOG_DIR=directory
        ):

            @telemetry.measured_export
            def export():
                with telemetry.stage("kvrocks_ingest", job_id=42):
                    state = telemetry.read_progress()
                    self.assertTrue(state["active"])
                    self.assertEqual(state["stage"], "kvrocks_ingest")
                    self.assertEqual(state["job_id"], 42)
                    telemetry.record_ingest_batch(32, False)
                    self.assertEqual(
                        telemetry.read_progress()["kvrocks_last_batch_size"], 32
                    )
                    telemetry.record_ingest_batch(1, True)
                    self.assertEqual(
                        telemetry.read_progress()["kvrocks_write_mode"], "interactive"
                    )
                    telemetry.record_ingest_batch(1, True)
                telemetry.progress(jobs_completed=1, documents_completed=10)
                return {}

            export()
            state = telemetry.read_progress()
            self.assertFalse(state["active"])
            self.assertEqual(state["jobs_completed"], 1)
            self.assertEqual(state["kvrocks_bulk_documents"], 32)
            self.assertEqual(state["kvrocks_interactive_documents"], 2)
            self.assertEqual(state["timings"]["kvrocks_ingest"]["calls"], 1)
            self.assertIsNone(telemetry.CURRENT.get())

    def test_exception_preserved_and_no_sensitive_message(self):
        with tempfile.TemporaryDirectory() as directory, app.app_context(), patch.dict(
            app.config, LOG_DIR=directory
        ):

            @telemetry.measured_export
            def export():
                with telemetry.stage("sql_persist"):
                    raise ValueError("SECRET")

            with self.assertRaises(ValueError):
                export()
            state = telemetry.read_progress()
            self.assertEqual(state["failed_stage"], "sql_persist")
            self.assertFalse(state["active"])
            self.assertNotIn("SECRET", str(state))

    def test_unwritable_telemetry_does_not_break_export(self):
        with app.app_context(), patch.object(
            telemetry.tempfile, "NamedTemporaryFile", side_effect=OSError
        ):

            @telemetry.measured_export
            def export():
                with telemetry.stage("read_parse"):
                    return {"documents_exported": 1}

            self.assertEqual(export()["documents_exported"], 1)
