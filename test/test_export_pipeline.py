"""Exercise overlapped scheduler ticks with archived reports and durable SQL state."""

import json
import os
import runpy
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import scoped_session, sessionmaker
from test.test_scheduler import isolated_scheduler

# pylint: disable=protected-access


class ExportPipelineTest(unittest.TestCase):
    """Only Meilisearch and Kvrocks are simulated. Each tick reloads SQL state."""

    @classmethod
    def setUpClass(cls):
        cls.scheduler, _, _ = isolated_scheduler()

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        engine = create_engine(f"sqlite:///{self.directory}/jobs.db")
        stack.callback(engine.dispose)
        self.scheduler.Jobs.metadata.create_all(engine)
        self.sql = scoped_session(sessionmaker(bind=engine))
        stack.callback(self.sql.remove)
        stack.enter_context(patch.object(self.scheduler.db, "session", self.sql))
        stack.enter_context(
            patch.dict(os.environ, PLUM_INDEX_STATE_DIR=str(self.directory))
        )
        stack.enter_context(
            patch("app.utils.index_activity.monitor_for", return_value=None)
        )
        stack.enter_context(patch.object(self.scheduler, "MEILI_EXPORT_BATCH_SIZE", 3))
        self.meili = Mock()
        stack.enter_context(patch.dict(self.scheduler.db.app.config, MEILI_IDX=self.meili))
        self.pending = {}
        self.posts = []
        self.meili.add_documents.side_effect = self.accept
        self.meili.get_task.side_effect = lambda uid: SimpleNamespace(
            status=self.pending[uid], error=None
        )
        self.meili.get_tasks.side_effect = lambda filters: SimpleNamespace(
            results=[
                uid
                for uid, status in self.pending.items()
                if status in filters["statuses"]
            ]
        )
        self.indexed = []
        self.writer = stack.enter_context(
            patch.object(
                self.scheduler, "ingest_indexer_sources", side_effect=self.write_kv
            )
        )
        context = self.scheduler.ExportContext(
            self.meili, Mock(), str(self.directory), {}, []
        )
        stack.enter_context(
            patch.object(self.scheduler, "_build_export_context", return_value=context)
        )

    def archive(self, number, ports, finished=True):
        """One IP, distinct dates per report. Repeating port 80 gives the same UID."""
        uid = f"a-job-{number}"
        path = self.directory / "a" / f"{uid}.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "addr": "1.1.1.1",
                    "endtime": f"2026-01-{number:02}T00:00:00",
                    "ports": [
                        {"portid": str(port), "protocol": "tcp"} for port in ports
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.sql.add(
            self.scheduler.Jobs(id=number, uid=uid, job=uid, finished=finished)
        )
        self.sql.commit()
        return path

    @staticmethod
    def labels(docs):
        return [
            (doc["body"]["endtime"][8:10], doc["body"]["ports"][0]["portid"])
            for doc in docs
        ]

    def accept(self, docs):
        self.posts.append(self.labels(docs))
        uid = len(self.posts)
        self.pending[uid] = "processing"
        return SimpleNamespace(task_uid=uid)

    def write_kv(self, _indexer, docs, **_kwargs):
        self.indexed.extend(self.labels(docs))
        return True

    def tick(self):
        return self.scheduler.task_export_to_dbs()

    def test_idle_tick_then_arrival_and_finalization(self):
        """A newly eligible report is picked up on the next tick."""
        build_context = self.scheduler._build_export_context
        self.archive(1, [443], finished=False)
        self.assertEqual(self.tick(), self.scheduler._export_summary(0))
        build_context.assert_not_called()

        self.sql.query(self.scheduler.Jobs).filter_by(id=1).update({"finished": True})
        self.sql.commit()
        self.assertEqual(self.tick()["documents_submitted"], 1)
        build_context.reset_mock()
        self.assertEqual(self.tick()["meili_tasks_pending"], 1)
        build_context.assert_not_called()
        self.pending[1] = "succeeded"
        self.assertEqual(self.tick()["documents_integrated"], 1)
        self.assertEqual(self.indexed, [("01", "443")])
        build_context.reset_mock()
        self.assertEqual(self.tick(), self.scheduler._export_summary(0))
        build_context.assert_not_called()

    def queue(self):
        jobs = (
            self.sql.query(self.scheduler.Jobs).order_by(self.scheduler.Jobs.id).all()
        )
        result = [
            (
                j.id,
                j.meili_task_uid,
                j.meili_submission_start,
                j.meili_documents_submitted,
                j.exported,
            )
            for j in jobs
        ]
        self.sql.remove()
        return result

    def test_rule_cache_tracks_committed_edits_without_notification(self):
        """A separate SQL writer can change rules even when Kvrocks notification fails."""
        cache = self.scheduler.ExportRuleCache()
        config = {"TLDADD": []}
        model = self.scheduler.TagRules
        self.sql.add(
            model(
                uuid="one",
                name="One",
                description="",
                query="port:22",
                tags="proto:ssh",
            )
        )
        self.sql.commit()

        def load():
            try:
                return cache.get(self.sql, config)[0]
            finally:
                self.sql.remove()

        with patch.object(
            self.scheduler,
            "compile_tag_rule_records",
            wraps=self.scheduler.compile_tag_rule_records,
        ) as compile_rules:
            initial = load()
            for _ in range(100):
                self.assertIs(load(), initial)
            self.assertEqual(compile_rules.call_count, 1)
            with self.sql.session_factory() as writer:
                row = writer.query(model).one()
                row.query = "port:2222"
                writer.flush()
                self.assertIs(load(), initial)
                writer.commit()
            edited = load()
            self.assertEqual(edited["rules"]["one"]["query"], "port:2222")
            self.assertEqual(initial["rules"]["one"]["query"], "port:22")
            self.assertEqual(compile_rules.call_count, 2)
            self.sql.query(model).update({"name": "Renamed"})
            self.sql.commit()
            self.assertIs(load(), edited)
            self.sql.query(model).update({"active": False})
            self.sql.commit()
            self.assertEqual(load()["rules"], {})
            self.sql.query(model).update({"active": True})
            self.sql.commit()
            self.assertEqual(load()["revision"], edited["revision"])
            self.sql.add(
                self.scheduler.CollectedHeaders(
                    header_name="x-test", collect_value=True
                )
            )
            self.sql.commit()
            self.assertIn("x-test", load()["parser"]["HTTP_HEADER_COLLECTION"])
            config["TLDADD"].append("local")
            self.assertEqual(load()["parser"]["TLDADD"], ["local"])
            self.sql.query(model).delete()
            self.sql.commit()
            self.assertEqual(load()["rules"], {})

    def test_committed_revision_switches_between_ingestion_batches(self):
        """A long finalization can observe a rule edit from a separate process."""
        backend = Mock(accepts_source_documents=True)
        backend.raw.get.return_value = "old"
        context = self.scheduler.ExportContext(
            self.meili, backend, "", {}, [], {"revision": "old"}
        )
        changed = replace(context, live_rule_snapshot={"revision": "new"})
        self.scheduler._build_export_context.return_value = changed
        revisions = []

        def ingest(_index, _docs, live_snapshot, **_kwargs):
            revisions.append(live_snapshot["revision"])
            backend.raw.get.return_value = "new"
            return True

        self.writer.side_effect = ingest
        jobs = [{"id": 1, "uid": "a", "total": 7, "submitted": 7}]
        with patch.object(
            self.scheduler, "_load_job_export_documents", return_value=[{}] * 7
        ):
            self.assertEqual(
                self.scheduler._finalize_ready_export_jobs(jobs, context), (7, 1)
            )
        self.assertEqual(revisions, ["old", "new", "new"])
        self.scheduler._build_export_context.assert_called_once_with()

    def test_partial_report_keeps_order_across_overlap_and_crash(self):
        self.archive(1, [80], finished=False)
        self.archive(2, [80])
        self.archive(3, [81, 82, 80])
        self.archive(4, [84])
        self.archive(5, [85])
        self.tick()
        self.assertEqual(self.posts, [[("02", "80"), ("03", "81"), ("03", "82")]])
        self.sql.query(self.scheduler.Jobs).filter_by(id=1).update({"finished": True})
        self.sql.commit()
        self.tick()
        self.assertEqual(self.indexed, [])
        self.assertEqual(len(self.posts), 1)
        self.pending[1] = "succeeded"

        def stop_in_kv(indexer, docs, **kw):
            self.write_kv(indexer, docs, **kw)
            raise SystemExit("lost power during older KV write")

        self.writer.side_effect = stop_in_kv
        with self.assertRaises(SystemExit):
            self.tick()
        self.assertEqual(self.posts[1], [("03", "80"), ("01", "80"), ("04", "84")])
        self.assertEqual(
            self.queue()[:3],
            [(1, 2, 0, 1, False), (2, 1, 0, 1, False), (3, 2, 2, 3, False)],
        )
        self.pending[2] = "succeeded"
        self.writer.side_effect = self.write_kv
        self.assertEqual(self.tick()["documents_integrated"], 1)
        self.assertEqual(len(self.posts), 2)
        self.assertEqual(self.indexed, [("02", "80"), ("02", "80")])

        summary = self.tick()
        self.assertEqual(summary["documents_integrated"], 5)
        self.assertEqual(summary["documents_submitted"], 1)
        self.assertEqual(
            self.indexed[2:],
            [("03", "81"), ("03", "82"), ("03", "80"), ("01", "80"), ("04", "84")],
        )
        self.pending[3] = "succeeded"
        self.assertEqual(self.tick()["documents_integrated"], 1)
        self.assertTrue(all(j[4] for j in self.queue()))

    def test_lost_successor_reply_replays_only_reserved_ranges(self):
        self.archive(1, [80], finished=False)
        self.archive(2, [80, 81])
        self.archive(3, [82, 80, 83, 84, 85])
        self.tick()
        self.pending[1] = "succeeded"

        def lose_reply(docs):
            self.accept(docs)
            raise TimeoutError("lost Meili response")

        self.meili.add_documents.side_effect = lose_reply
        with self.assertLogs("flask_appbuilder", level="ERROR"):
            result = self.tick()
        self.assertEqual(result["errors"], 1)
        self.assertEqual(result["documents_integrated"], 2)
        self.assertEqual(self.posts[1], [("03", "80"), ("03", "83"), ("03", "84")])
        self.assertEqual(self.queue()[2], (3, None, 1, 4, False))
        self.sql.query(self.scheduler.Jobs).filter_by(id=1).update({"finished": True})
        self.sql.commit()

        self.meili.add_documents.side_effect = self.accept
        self.tick()
        self.assertEqual(len(self.posts), 2)
        self.pending[2] = "succeeded"
        self.tick()
        self.assertEqual(self.posts[2], self.posts[1])
        self.pending[3] = "failed"
        self.tick()
        self.tick()
        self.assertEqual(self.posts[3], self.posts[1])
        self.pending[4] = "succeeded"
        self.tick()
        self.assertEqual(self.posts[4], [("03", "85"), ("01", "80")])
        self.pending[5] = "succeeded"
        self.assertEqual(self.tick()["documents_integrated"], 6)
        self.assertEqual(self.indexed[-1], ("01", "80"))
        self.assertTrue(all(j[4] for j in self.queue()))

    def test_old_succeeded_task_finishes_even_if_next_archive_is_invalid(self):
        self.archive(1, [80, 81, 82])
        path = self.archive(2, [80])
        self.tick()
        self.sql.query(self.scheduler.Jobs).filter_by(id=1).update(
            {"meili_submission_start": None}
        )
        self.sql.commit()
        path.write_text("{", encoding="utf-8")
        self.pending[1] = "succeeded"
        with self.assertLogs("flask_appbuilder", level="ERROR"):
            result = self.tick()
        self.assertEqual(result["documents_integrated"], 3)
        self.assertEqual(result["errors"], 1)
        self.assertEqual(len(self.posts), 1)
        self.assertEqual(
            self.queue(), [(1, None, None, 0, True), (2, None, None, 0, False)]
        )

    def test_crash_after_reservation_before_post(self):
        self.archive(1, [80, 81])
        self.meili.add_documents.side_effect = SystemExit("interrupted before POST")
        with self.assertRaises(SystemExit):
            self.tick()
        self.assertEqual(self.queue(), [(1, None, 0, 2, False)])
        self.archive(2, [82])
        self.meili.add_documents.side_effect = self.accept
        self.tick()
        self.assertEqual(self.posts, [[("01", "80"), ("01", "81")]])
        self.assertEqual(self.queue()[1], (2, None, None, 0, False))

    def test_concurrent_export_tick_yields_without_submitting(self):
        self.archive(1, [80])
        with self.scheduler.file_lock(self.directory / "export.lock"):
            self.assertTrue(self.tick()["export_worker_busy"])
        self.assertEqual(self.posts, [])
        self.tick()
        self.assertEqual(len(self.posts), 1)


class ExportMigrationTest(unittest.TestCase):
    """Preserve existing jobs when adding the export reservation column."""

    def test_preserves_an_existing_task_and_offset_on_repeated_upgrade(self):
        root = Path(__file__).resolve().parents[1]
        (script,) = (root / "webapp/sql_upd").glob("38_*.py")
        migrate = runpy.run_path(str(script))["migrate"]
        connection = sqlite3.connect(":memory:")
        self.addCleanup(connection.close)
        connection.execute(
            "CREATE TABLE jobs(id INTEGER, meili_task_uid INTEGER, meili_documents_submitted INTEGER)"
        )
        connection.execute("INSERT INTO jobs VALUES (1, 42, 1700)")
        migrate(connection)
        migrate(connection)
        self.assertEqual(
            connection.execute("SELECT * FROM jobs").fetchall(), [(1, 42, 1700, None)]
        )
