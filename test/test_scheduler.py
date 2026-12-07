#!/usr/bin/env python3
"""Regression tests for scheduler job recovery."""

# pylint: disable=wrong-import-position,protected-access,duplicate-code,too-many-public-methods

import importlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import uuid
from contextlib import closing
from datetime import datetime, timedelta
from functools import lru_cache
from types import SimpleNamespace
from unittest import TestCase, mock

from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import scoped_session, sessionmaker

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(BASE_DIR, "webapp"))


@lru_cache(maxsize=1)
def isolated_scheduler():
    """Share the startup mocks for tests of the same scheduler module."""
    with (
        mock.patch("apscheduler.schedulers.background.BackgroundScheduler.start"),
        mock.patch("meilisearch.Client") as client,
        mock.patch("app.utils.kvrocks.KVrocksIndexer") as kvrocks_indexer,
    ):
        client.return_value.index.return_value.get_searchable_attributes.return_value = (
            []
        )
        return importlib.import_module("app.scheduler"), client, kvrocks_indexer


class StalledJobWatchdogTest(TestCase):
    """Tests for the scheduler's two-hour stalled-job watchdog."""

    @classmethod
    def setUpClass(cls):
        """Import scheduler with external services mocked."""
        cls.scheduler, cls.meili_client_constructor, cls.kvrocks_indexer_constructor = (
            isolated_scheduler()
        )

    def _export_context(self, meili_index, kvrocks_index):
        """Build isolated export dependencies for state-machine tests."""
        return self.scheduler.ExportContext(
            meili_idx=meili_index,
            kvrocks_idx=kvrocks_index,
            input_dir="/tmp",
            parser_config={},
            active_tag_rules=[],
        )

    def test_timeout_is_exactly_two_hours(self):
        """A job at the two-hour boundary is eligible for release."""
        now = datetime(2026, 7, 29, 12, 0, 0)
        self.assertEqual(
            now - self.scheduler.STALLED_JOB_TIMEOUT,
            datetime(2026, 7, 29, 10, 0, 0),
        )

    def test_requested_detection_statistics_dispatch(self):
        """A click schedules a one-shot worker without rescheduling the nightly job."""
        from app.utils.detection_stats import request_snapshot

        with (
            tempfile.TemporaryDirectory() as work,
            mock.patch.object(
                self.scheduler, "state_directory", return_value=Path(work)
            ),
            mock.patch.object(self.scheduler, "refresh_overview") as overview,
            mock.patch.object(self.scheduler, "refresh_snapshot") as refresh,
        ):
            cron = self.scheduler.scheduler.get_job("nightly_detection_statistics")
            dispatch = self.scheduler.db.app.extensions["plum_dispatch_detection_stats"]
            with mock.patch.object(self.scheduler.scheduler, "add_job") as enqueue:
                dispatch()
                enqueue.assert_not_called()
                request_snapshot(Path(work))
                with mock.patch.object(self.scheduler.index_supervisor, "tick"):
                    self.scheduler.task_supervise_indexing()
                enqueue.assert_called_once()
                (worker,) = enqueue.call_args.args
                self.assertEqual(enqueue.call_args.kwargs["trigger"], "date")
                worker(**enqueue.call_args.kwargs["kwargs"])
            overview.assert_called_once()
            refresh.assert_called_once()
            worker(requested_only=True)
            overview.assert_called_once()
            refresh.assert_called_once()
            overview.side_effect = RuntimeError("Inventory unavailable")
            with self.assertLogs("flask_appbuilder", level="ERROR"):
                worker()
            self.assertEqual(refresh.call_count, 2)
            self.assertEqual(
                self.scheduler.scheduler.get_job(cron.id).trigger, cron.trigger
            )

    def _routing_fixture(self, database_url="sqlite:///:memory:"):
        """Create real scheduler states in a disposable database."""
        models = importlib.import_module("app.models")
        engine = create_engine(database_url)
        self.addCleanup(engine.dispose)
        models.Targets.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        self.addCleanup(session.close)
        now = self.scheduler.utcnow_naive()
        profile = models.ScanProfiles(
            name="Routing test", scan_cycle_minutes=60, apply_to_all=True
        )
        cycle = models.ScanProfileCycles(
            scanprofile=profile, started_at=now, status="running", max_target_id=3
        )
        zero = models.AutonomousSystems(asn=0, name="Not routed")
        states = [
            models.TargetScanStates(
                scanprofile=profile,
                target=models.Targets(
                    id=index,
                    value=value,
                    autonomous_system=zero,
                    network_updated_at=now,
                ),
            )
            for index, value in enumerate(
                ("192.0.2.0/24", "2001:db8::/120", "example.org"), start=1
            )
        ]
        session.add_all([cycle, *states])
        session.commit()
        return models, session, profile, cycle, states

    def test_filtered_targets_become_agent_jobs_grouped_by_ports(self):
        """Kvrocks groups preserve exact ports and 256-target job boundary."""
        models = importlib.import_module("app.models")
        engine = create_engine("sqlite:///:memory:")
        self.addCleanup(engine.dispose)
        models.Model.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        self.addCleanup(session.close)
        profile = models.ScanProfiles(
            name="Filtered", search_query="tag:vendor:nginx", filter_revision=1
        )
        cycle = models.ScanProfileCycles(
            scanprofile=profile,
            status="running",
            filter_revision=1,
            preparation_status="ready",
        )
        target = models.Targets(value="93.184.216.0/24", is_ip_cidr=True)
        session.add_all([profile, cycle, target])
        session.flush()
        records = {}
        for offset in range(257):
            ports = "80,443" if offset < 256 else "8443"
            records.setdefault(ports, []).append(
                json.dumps(
                    {
                        "target_id": target.id,
                        "kind": "ip",
                        "value": f"93.184.{offset // 256}.{offset % 256}",
                        "family": None,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
            )
        session.commit()

        class WorkStore:
            def iter_groups(self):
                return [
                    (ports, {"kind": "ip", "family": None, "ports": ports})
                    for ports, members in records.items() if members
                ]

            @staticmethod
            def peek(group_id, limit):
                return records[group_id][:limit]

            @staticmethod
            def acknowledge(group_id, members):
                records[group_id] = [
                    member for member in records[group_id] if member not in members
                ]

            def empty(self):
                return not any(records.values())

            @staticmethod
            def reset():
                return None

        with mock.patch.object(self.scheduler.db, "session", session), mock.patch.object(
            self.scheduler, "FilteredWorkStore", return_value=WorkStore()
        ):
            created = self.scheduler._stage_filtered_jobs(
                profile, cycle, "banner.nse", max_jobs=2
            )
        self.assertEqual(created, 2)
        jobs = session.query(models.Jobs).order_by(models.Jobs.scan_ports).all()
        self.assertEqual(
            [(job.scan_ports, len(job.job.split(","))) for job in jobs],
            [("80,443", 256), ("8443", 1)],
        )
        self.assertEqual(session.query(models.FilteredScanTargets).count(), 0)
        self.assertEqual(cycle.preparation_status, "queued")

    def test_filtered_job_commit_is_recovered_before_kvrocks_ack(self):
        """A retry acknowledges the same deterministic job without duplicating it."""
        models = importlib.import_module("app.models")
        engine = create_engine("sqlite:///:memory:")
        self.addCleanup(engine.dispose)
        models.Model.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        self.addCleanup(session.close)
        profile = models.ScanProfiles(
            name="Filtered", search_query="tag:vendor:nginx", filter_revision=1
        )
        cycle = models.ScanProfileCycles(
            scanprofile=profile, status="running", filter_revision=1,
            preparation_status="ready",
        )
        target = models.Targets(value="192.0.2.0/24", is_ip_cidr=True)
        session.add_all([profile, cycle, target])
        session.commit()
        member = json.dumps(
            {"target_id": target.id, "kind": "ip", "value": "192.0.2.1", "family": None},
            sort_keys=True, separators=(",", ":"),
        )

        class WorkStore:
            pending = [member]
            fail = True

            def iter_groups(self):
                return [("group", {"kind": "ip", "family": None, "ports": "443"})]

            def peek(self, _group_id, _limit):
                return list(self.pending)

            def acknowledge(self, _group_id, _members):
                if self.fail:
                    self.fail = False
                    raise self_scheduler.RedisError("test acknowledgement failure")
                self.pending.clear()

            def empty(self):
                return not self.pending

            @staticmethod
            def reset():
                return None

        self_scheduler = self.scheduler
        store = WorkStore()
        with mock.patch.object(self.scheduler.db, "session", session), mock.patch.object(
            self.scheduler, "FilteredWorkStore", return_value=store
        ):
            self.assertEqual(
                self.scheduler._stage_filtered_jobs(
                    profile, cycle, "", max_jobs=1, deadline=0
                ), 0
            )
            self.assertEqual(session.query(models.Jobs).count(), 0)
            self.assertEqual(store.pending, [member])
            with self.assertRaises(self.scheduler.RedisError):
                self.scheduler._stage_filtered_jobs(profile, cycle, "", max_jobs=1)
            self.assertEqual(session.query(models.Jobs).count(), 1)
            self.assertEqual(
                self.scheduler._stage_filtered_jobs(profile, cycle, "", max_jobs=1), 0
            )
        self.assertEqual(session.query(models.Jobs).count(), 1)
        self.assertEqual(cycle.preparation_status, "queued")

    def test_filtered_revision_closes_old_cycle_and_restarts_immediately(self):
        """A changed filter abandons old preparation and starts one fresh cycle."""
        models = importlib.import_module("app.models")
        engine = create_engine("sqlite:///:memory:")
        self.addCleanup(engine.dispose)
        models.Model.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        self.addCleanup(session.close)
        profile = models.ScanProfiles(
            name="recovery", search_query="banner.lk:hello", filter_revision=1,
            filter_enabled=True, apply_to_all=False,
        )
        cycle = models.ScanProfileCycles(
            scanprofile=profile, filter_revision=1, status="running",
            preparation_status="extracting",
        )
        session.add(cycle)
        session.commit()
        with mock.patch.object(self.scheduler.db, "session", session), mock.patch.object(
            session, "remove", create=True
        ), mock.patch.object(self.scheduler, "prepare_cycle", return_value=1) as prepare:
            self.assertNotIn("error", self.scheduler.task_prepare_filtered_scans())
            prepare.assert_called_once_with(cycle.id, self.scheduler.index)
            prepare.reset_mock()
            profile.filter_revision = 2
            session.commit()
            self.assertNotIn("error", self.scheduler.task_prepare_filtered_scans())
            session.expire_all()
            old = session.get(models.ScanProfileCycles, cycle.id)
            self.assertEqual(old.status, "finished")
            self.assertEqual(old.preparation_status, "superseded_kvrocks")
            current = (
                session.query(models.ScanProfileCycles)
                .filter_by(scanprofile_id=profile.id, status="running")
                .one()
            )
            self.assertEqual(current.filter_revision, 2)
            prepare.assert_called_once_with(current.id, self.scheduler.index)

    def test_cached_unannounced_jobs_finish_without_scanner_or_export(self):
        """Fresh ASN zero completes IPv4/IPv6 while FQDN work stays queued."""
        models, session, profile, cycle, states = self._routing_fixture()
        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(self.scheduler, "refresh_target_network") as refresh:
            ready, skipped, deferred = self.scheduler._prepare_routing_states(
                states, float("inf")
            )
            self.assertEqual(ready, [states[2]])
            self.assertEqual(skipped, states[:2])
            self.assertFalse(deferred)
            refresh.assert_not_called()
            with session.no_autoflush:
                count, completed = self.scheduler._complete_unannounced_states(
                    profile, skipped, "80", "", cycle, max_jobs=10
                )
                self.scheduler._stage_jobs_for_profile(
                    profile, ready, "80", "", cycle, max_jobs=10
                )
            session.commit()
            self.assertEqual(count, 2)
            self.assertEqual(completed, {states[0].id, states[1].id})
            jobs = session.query(models.Jobs).all()
            done = [job for job in jobs if job.finished]
            self.assertEqual(len(done), 2)
            for job in done:
                self.assertTrue(job.exported)
                self.assertFalse(job.active)
                self.assertIsNone(job.bot_id)
                self.assertIsNone(job.job_start)
                self.assertEqual(job.meili_documents_total, 0)
                self.assertLessEqual(job.scan_unit_count, 256)
            self.assertEqual(
                [job.job for job in jobs if not job.finished], ["example.org"]
            )
            self.scheduler.reconcile_scanprofile_cycle(
                profile.id, cycle, prune_history=False
            )
            self.assertEqual(cycle.completed_target_count, 2)
            self.assertEqual(cycle.status, "running")
            self.assertFalse(states[0].working)
            self.assertTrue(states[2].working)

    def test_stale_routing_is_rechecked_and_failure_is_deferred(self):
        """A newly routed CIDR scans; lookup failure never completes a target."""
        models, session, _, _, states = self._routing_fixture()
        for state in states[:2]:
            state.target.network_updated_at -= timedelta(hours=25)
        session.commit()

        def refresh(target_id):
            """Provide the refresh test fixture."""
            self.assertFalse(session.in_transaction())
            if target_id == 1:
                session.get(models.Targets, target_id).autonomous_system = (
                    models.AutonomousSystems(asn=64500, name="Routed")
                )
                session.get(models.Targets, target_id).network_updated_at = (
                    self.scheduler.utcnow_naive()
                )
                session.commit()
                return "updated"
            return "failed"

        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(
            self.scheduler, "refresh_target_network", side_effect=refresh
        ) as lookup:
            ready, skipped, deferred = self.scheduler._prepare_routing_states(
                states, float("inf")
            )
        self.assertEqual(lookup.call_count, 2)
        self.assertEqual(ready, [states[0], states[2]])
        self.assertFalse(skipped)
        self.assertEqual(deferred, {states[1].id})
        self.assertIsNone(states[1].last_scan)
        self.assertFalse(states[1].working)

    def test_routing_deadline_defers_stale_checks_without_http(self):
        """Queue generation stops starting lookups after its time budget."""
        _, session, _, _, states = self._routing_fixture()
        states[0].target.network_updated_at = None
        session.commit()
        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(self.scheduler, "refresh_target_network") as lookup:
            ready, skipped, deferred = self.scheduler._prepare_routing_states(states, 0)
        lookup.assert_not_called()
        self.assertEqual(ready, [states[2]])
        self.assertEqual(skipped, [states[1]])
        self.assertEqual(deferred, {states[0].id})

    def test_all_unannounced_cycle_finishes_and_next_cycle_rechecks(self):
        """Full scheduler tick closes a skipped cycle and resumes when routed."""
        models, session, profile, cycle, states = self._routing_fixture()
        states[2].target.active = False
        profile.current_cycle_id = cycle.id
        session.commit()
        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(
            self.scheduler, "_should_run_orphan_state_release", return_value=False
        ), mock.patch.object(
            self.scheduler, "_sync_missing_scan_states", return_value=0
        ), mock.patch.object(
            self.scheduler, "_serialize_profile_ports", return_value="80"
        ), mock.patch.object(
            self.scheduler, "_serialize_profile_nses", return_value=""
        ), mock.patch.object(
            self.scheduler, "refresh_target_network"
        ) as refresh:
            summary = self.scheduler.task_create_jobs()
            refresh.assert_not_called()
            self.assertEqual(summary["jobs_created"], 0)
            self.assertEqual(summary["unannounced_jobs_completed"], 2)
            self.assertEqual(cycle.status, "finished")
            self.assertEqual(cycle.completed_target_count, 2)
            self.assertEqual(cycle.completed_scan_unit_count, 512)
            with mock.patch.object(session, "remove", create=True):
                self.assertFalse(self.scheduler._load_export_job_states())
            self.assertEqual(self.scheduler.task_create_jobs()["jobs_created"], 0)
            self.assertEqual(session.query(models.Jobs).count(), 2)

            # The next due cycle must consult CIRCL again after cache expiry.
            for state in states[:2]:
                state.last_scan -= timedelta(hours=25)
                state.target.network_updated_at -= timedelta(hours=25)
            session.commit()

            def routed(target_id):
                """Provide the routed test fixture."""
                target = session.get(models.Targets, target_id)
                target.autonomous_system = models.AutonomousSystems(
                    asn=64500 + target_id, name="Now routed"
                )
                target.network_updated_at = self.scheduler.utcnow_naive()
                session.commit()
                return "updated"

            refresh.side_effect = routed
            summary = self.scheduler.task_create_jobs()
            self.assertEqual(refresh.call_count, 2)
            self.assertEqual(summary["jobs_created"], 2)
            self.assertEqual(summary["unannounced_jobs_completed"], 0)

    def test_watchdog_updates_only_stalled_job_state(self):
        """Watchdog clears claim fields and preserves unfinished state."""
        session = mock.Mock()
        query = session.query.return_value
        query.filter.return_value.update.return_value = 2
        with mock.patch.object(self.scheduler.db, "session", session):
            summary = self.scheduler.task_release_stalled_jobs(
                datetime(2026, 7, 29, 12, 0, 0)
            )

        self.assertEqual(summary, {"stalled_jobs_released": 2})
        session.commit.assert_called_once_with()
        updates = query.filter.return_value.update.call_args.args[0]
        self.assertFalse(updates[self.scheduler.Jobs.active])
        self.assertIsNone(updates[self.scheduler.Jobs.bot_id])
        self.assertIsNone(updates[self.scheduler.Jobs.job_start])

    def test_watchdog_releases_write_lock_when_no_job_matches(self):
        """A no-op UPDATE must release its SQLite write transaction."""
        session = mock.Mock()
        session.query.return_value.filter.return_value.update.return_value = 0
        with mock.patch.object(self.scheduler.db, "session", session):
            summary = self.scheduler.task_release_stalled_jobs()

        self.assertEqual(summary, {"stalled_jobs_released": 0})
        session.commit.assert_not_called()
        session.rollback.assert_called_once_with()

    def test_scan_tick_retries_stalled_job_after_sqlite_writer_releases_lock(self):
        """Exercise a real SQLite writer lock and recover on the following tick."""
        directory = self.enterContext(
            tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        )
        path = Path(directory) / "jobs.db"
        engine = create_engine(f"sqlite:///{path}")
        self.addCleanup(engine.dispose)
        jobs = self.scheduler.Jobs
        jobs.metadata.create_all(engine)
        attempt = str(uuid.uuid4())
        with sessionmaker(bind=engine)() as setup:
            setup.add(
                jobs(
                    uid=str(uuid.uuid4()),
                    job="192.0.2.1",
                    job_start=self.scheduler.utcnow_naive() - timedelta(hours=3),
                    active=True,
                    finished=False,
                    attempt_uid=attempt,
                )
            )
            setup.commit()

        with engine.connect() as connection, closing(sqlite3.connect(path)) as writer:
            connection.exec_driver_sql("PRAGMA busy_timeout=0")
            session = scoped_session(sessionmaker(bind=connection))
            with mock.patch.object(
                self.scheduler.db, "session", session
            ), mock.patch.object(
                self.scheduler, "_run_queue_generation_step"
            ) as create_jobs, mock.patch.object(
                self.scheduler, "task_sync_queued_profile_jobs"
            ) as sync_profiles:
                writer.execute("BEGIN IMMEDIATE")
                with self.assertLogs(self.scheduler.logger, level="WARNING") as logs:
                    self.scheduler.task_master_of_puppets()
                self.assertIn("retrying on the next tick", logs.output[0])
                self.assertFalse(connection.in_transaction())
                create_jobs.assert_not_called()
                sync_profiles.assert_not_called()
                self.assertEqual(
                    writer.execute("SELECT active, attempt_uid FROM jobs").fetchone(),
                    (1, attempt),
                )
                writer.rollback()

                self.scheduler.task_master_of_puppets()
                create_jobs.assert_called_once_with()
                sync_profiles.assert_called_once_with()
                self.assertEqual(
                    writer.execute("SELECT active, attempt_uid FROM jobs").fetchone(),
                    (0, None),
                )

    def test_scan_tick_propagates_other_sqlite_operational_errors(self):
        """A missing table still fails with its original exception."""
        failure = OperationalError(
            "UPDATE jobs", {}, sqlite3.OperationalError("no such table: jobs")
        )
        with mock.patch.object(
            self.scheduler.db, "session"
        ) as session, mock.patch.object(
            self.scheduler, "task_release_stalled_jobs", side_effect=failure
        ):
            with self.assertRaises(OperationalError) as caught:
                self.scheduler.task_master_of_puppets()
        self.assertIs(caught.exception, failure)
        session.rollback.assert_not_called()
        self.assertEqual(session.remove.call_count, 2)

    def test_timeout_is_timedelta(self):
        """Timeout remains a fixed two-hour duration, not scheduler interval."""
        self.assertEqual(self.scheduler.STALLED_JOB_TIMEOUT, timedelta(hours=2))

    def test_backend_clients_have_finite_request_timeouts(self):
        """An unavailable search backend cannot occupy the scheduler forever."""
        self.assertEqual(
            self.meili_client_constructor.call_args.kwargs["timeout"],
            10,
        )
        self.assertEqual(
            self.kvrocks_indexer_constructor.call_args.kwargs["socket_timeout"],
            10,
        )

    def test_backend_maintenance_has_an_independent_scheduler_slot(self):
        """A stuck maintenance run cannot suppress scan orchestration ticks."""
        jobs = {job.id: job for job in self.scheduler.scheduler.get_jobs()}

        self.assertIn("scan_orchestration", jobs)
        self.assertIn("scheduler_maintenance", jobs)
        self.assertIs(
            jobs["scan_orchestration"].func,
            self.scheduler.task_master_of_puppets,
        )
        self.assertIs(
            jobs["scheduler_maintenance"].func,
            self.scheduler.task_scheduler_maintenance,
        )
        cleanup = jobs["cleanup_jobs"]
        self.assertIs(cleanup.func, self.scheduler.task_cleanup_jobs)
        self.assertEqual(cleanup.trigger.interval, timedelta(minutes=10))
        self.assertEqual(cleanup.max_instances, 1)

    def test_maintenance_tick_runs_queue_watchdog_independently(self):
        """The one-minute maintenance slot observes a stuck orchestration slot."""
        call_order = []
        session = mock.Mock()
        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(
            self.scheduler,
            "_log_queue_generation_watchdog",
            side_effect=lambda: call_order.append("queue_watchdog") or {},
        ), mock.patch.object(
            self.scheduler,
            "task_export_to_dbs",
            side_effect=lambda: call_order.append("export") or {},
        ), mock.patch.object(
            self.scheduler,
            "task_run_due_reports",
            side_effect=lambda: call_order.append("reports") or {},
        ), mock.patch.object(
            self.scheduler,
            "task_cleanup_jobs",
        ) as cleanup_jobs, mock.patch.object(
            self.scheduler,
            "task_cleanup_search_sessions",
            side_effect=lambda: call_order.append("cleanup_search") or {},
        ), mock.patch.object(
            self.scheduler,
            "task_cleanup_export_jobs",
            side_effect=lambda: call_order.append("cleanup_export") or {},
        ):
            self.scheduler.task_scheduler_maintenance()

        cleanup_jobs.assert_not_called()
        self.assertEqual(
            call_order,
            [
                "queue_watchdog",
                "export",
                "reports",
                "cleanup_search",
                "cleanup_export",
            ],
        )

    def _job_cleanup_fixture(self):
        """Supply disposable job metadata and report storage for cleanup tests."""
        directory = Path(
            self.enterContext(
                tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
            )
        )
        path = directory / "jobs.db"
        engine = create_engine(f"sqlite:///{path}")
        self.addCleanup(engine.dispose)
        self.scheduler.Jobs.metadata.create_all(engine)
        session = scoped_session(sessionmaker(bind=engine))
        self.addCleanup(session.remove)
        self.enterContext(mock.patch.object(self.scheduler.db, "session", session))
        self.enterContext(
            mock.patch.dict(
                self.scheduler.db.app.config,
                {"JOB_SCAVENGE": 60, "JSON_FOLDER": str(directory)},
            )
        )
        return path, session

    def _archived_job(self, directory, session, **overrides):
        """Create an expired job and its archived JSON file."""
        defaults = {
            "uid": str(uuid.uuid4()),
            "job": "192.0.2.1",
            "active": False,
            "finished": True,
            "exported": True,
            "job_end": self.scheduler.utcnow_naive() - timedelta(days=61),
        }
        job = self.scheduler.Jobs(**{**defaults, **overrides})
        session.add(job)
        session.flush()
        report = directory / job.uid[0] / f"{job.uid}.json"
        report.parent.mkdir(exist_ok=True)
        report.write_text("[]", encoding="utf-8")
        return job, report

    def test_cleanup_distinguishes_empty_and_missing_reports(self):
        """Expire intentionally empty jobs and count only unexpected missing files."""
        path, session = self._job_cleanup_fixture()
        _, absent = self._archived_job(path.parent, session, report_empty=True)
        _, residual = self._archived_job(path.parent, session, report_empty=True)
        _, missing = self._archived_job(path.parent, session)
        recent, recent_file = self._archived_job(
            path.parent, session, report_empty=True, job_end=self.scheduler.utcnow_naive()
        )
        absent.unlink()
        missing.unlink()
        recent_file.unlink()
        recent_uid = recent.uid
        session.commit()

        summary = self.scheduler.task_cleanup_jobs()

        self.assertEqual(summary["jobs_removed"], 3)
        self.assertEqual(summary["files_deleted"], 1)
        self.assertEqual(summary["files_missing"], 1)
        self.assertEqual(summary["file_delete_errors"], 0)
        self.assertFalse(summary["deferred"])
        self.assertFalse(residual.exists())
        self.assertEqual(session.query(self.scheduler.Jobs).one().uid, recent_uid)

    def test_cleanup_defers_on_real_sqlite_lock_and_preserves_the_report(self):
        """A failed write leaves both the archived row and its file for retry."""
        path, session = self._job_cleanup_fixture()
        job, report = self._archived_job(path.parent, session)
        job_id = job.id
        session.commit()

        with closing(sqlite3.connect(path)) as writer:
            writer.execute("BEGIN IMMEDIATE")
            with self.assertLogs(self.scheduler.logger, level="WARNING") as logs:
                result = self.scheduler.task_cleanup_jobs()
            self.assertTrue(result["deferred"])
            self.assertIn("deferring the batch", logs.output[0])
            self.assertEqual(writer.execute("SELECT id FROM jobs").fetchone(), (job_id,))
            self.assertTrue(report.is_file())
            writer.rollback()

        result = self.scheduler.task_cleanup_jobs()
        self.assertFalse(result["deferred"])
        self.assertEqual(result["jobs_removed"], 1)
        self.assertEqual(result["files_deleted"], 1)
        self.assertIsNone(session.get(self.scheduler.Jobs, job_id))
        self.assertFalse(report.exists())

    def test_cleanup_batches_keep_remaining_and_unexported_report_files(self):
        """Each tick commits bounded batches, then resumes the remaining rows."""
        path, session = self._job_cleanup_fixture()
        reports = [self._archived_job(path.parent, session)[1] for _ in range(5)]
        unexported, pending_report = self._archived_job(
            path.parent, session, exported=False
        )
        pending_id = unexported.id
        session.commit()

        with (
            mock.patch.object(self.scheduler, "JOB_CLEANUP_BATCH_SIZE", 2),
            mock.patch.object(self.scheduler, "MAX_JOB_CLEANUP_BATCHES", 2),
            mock.patch.object(session, "commit", wraps=session.commit) as commit,
        ):
            result = self.scheduler.task_cleanup_jobs()
            self.assertEqual(commit.call_count, 2)
        self.assertEqual(result["jobs_removed"], 4)
        self.assertEqual(result["files_deleted"], 4)
        self.assertEqual([report.exists() for report in reports], [False] * 4 + [True])
        self.assertTrue(pending_report.exists())

        result = self.scheduler.task_cleanup_jobs()
        self.assertEqual(result["jobs_removed"], 1)
        self.assertFalse(reports[-1].exists())
        self.assertIsNotNone(session.get(self.scheduler.Jobs, pending_id))
        self.assertTrue(pending_report.exists())

    def test_cleanup_keeps_filtered_work_and_running_cycles(self):
        """Expire archived jobs while retaining their completed cycle counts."""
        path, session = self._job_cleanup_fixture()
        models = importlib.import_module("app.models")
        profile = models.ScanProfiles(name="Cleanup", apply_to_all=False)
        target = models.Targets(value="192.0.2.1")
        finished = models.ScanProfileCycles(
            scanprofile=profile, filter_revision=1, status="finished"
        )
        running = models.ScanProfileCycles(
            scanprofile=profile, filter_revision=1, status="running"
        )
        session.add_all([target, finished, running])
        done_job, done_report = self._archived_job(
            path.parent, session, scanprofile_cycle=finished
        )
        live_job, live_report = self._archived_job(
            path.parent, session, scanprofile_cycle=running
        )
        done_work = models.FilteredScanTargets(
            cycle=finished,
            configured_target=target,
            target_kind="ip",
            target_value=target.value,
            ports="443",
            completed_ports="443",
            status="completed",
            job=done_job,
        )
        session.add(done_work)
        session.flush()
        work_id, live_id = done_work.id, live_job.id
        session.commit()

        result = self.scheduler.task_cleanup_jobs()
        self.assertEqual(result["jobs_removed"], 1)
        self.assertFalse(done_report.exists())
        work = session.get(models.FilteredScanTargets, work_id)
        self.assertIsNone(work.job_id)
        self.assertEqual(work.status, "completed")
        self.assertEqual(work.completed_ports, "443")
        self.assertIsNotNone(session.get(models.Jobs, live_id))
        self.assertTrue(live_report.exists())

    def test_queue_generation_watchdog_reports_exact_stage_after_five_minutes(self):
        """Maintenance can diagnose create_jobs while its next ticks are skipped."""
        with self.scheduler._queue_generation_lock:
            original_progress = dict(self.scheduler._queue_generation_progress)
        try:
            with mock.patch.object(
                self.scheduler.time, "perf_counter", return_value=100.0
            ):
                self.scheduler._begin_queue_generation()
            with mock.patch.object(
                self.scheduler.time, "perf_counter", return_value=110.0
            ):
                self.scheduler._mark_queue_generation_stage(
                    "due_state_selection",
                    profile="Common Web",
                    profile_index=1,
                    profile_total=13,
                    cycle_id=20,
                    max_target_id=96520,
                    batch=1,
                    phase="never_scanned",
                    limit=256,
                    queue_waiting=0,
                    queue_target=256,
                )

            with mock.patch.object(self.scheduler.logger, "error") as early_error:
                early_status = self.scheduler._log_queue_generation_watchdog(now=399.0)
            self.assertFalse(early_status["stalled"])
            early_error.assert_not_called()

            with mock.patch.object(self.scheduler.logger, "error") as error_log:
                status = self.scheduler._log_queue_generation_watchdog(now=401.0)

            self.assertTrue(status["active"])
            self.assertTrue(status["stalled"])
            self.assertEqual(status["stage"], "due_state_selection")
            logged_values = error_log.call_args.args
            self.assertIn("Common Web", logged_values)
            self.assertIn("never_scanned", logged_values)
            self.assertIn(96520, logged_values)
            self.assertIn(256, logged_values)
        finally:
            with self.scheduler._queue_generation_lock:
                self.scheduler._queue_generation_progress.clear()
                self.scheduler._queue_generation_progress.update(original_progress)

    def test_queue_generation_watchdog_reports_five_zero_output_ticks(self):
        """Repeated completed ticks with no jobs produce a periodic diagnostic."""
        with self.scheduler._queue_generation_lock:
            original_progress = dict(self.scheduler._queue_generation_progress)
        try:
            for finished_at in (100.0, 160.0, 220.0, 280.0, 340.0):
                with mock.patch.object(
                    self.scheduler.time, "perf_counter", return_value=finished_at
                ):
                    self.scheduler._begin_queue_generation()
                    self.scheduler._finish_queue_generation(
                        {
                            "jobs_created": 0,
                            "profiles_total": 13,
                            "profiles_full": 0,
                            "profiles_without_due_states": 13,
                        }
                    )

            with mock.patch.object(self.scheduler.logger, "warning") as warning_log:
                status = self.scheduler._log_queue_generation_watchdog(now=401.0)

            self.assertFalse(status["active"])
            self.assertEqual(status["zero_output_ticks"], 5)
            self.assertEqual(status["zero_output_seconds"], 301)
            self.assertIn(
                "profiles_without_due_states=13",
                " ".join(str(value) for value in warning_log.call_args.args),
            )
        finally:
            with self.scheduler._queue_generation_lock:
                self.scheduler._queue_generation_progress.clear()
                self.scheduler._queue_generation_progress.update(original_progress)

    def test_scan_tick_generates_jobs_without_entering_backend_maintenance(self):
        """The scan tick cannot call a slow export path before creating jobs."""
        call_order = []

        with mock.patch.object(
            self.scheduler,
            "task_release_stalled_jobs",
            side_effect=lambda: call_order.append("watchdog") or {},
        ), mock.patch.object(
            self.scheduler,
            "task_create_jobs",
            side_effect=lambda: call_order.append("create_jobs") or {"jobs_created": 1},
        ), mock.patch.object(
            self.scheduler,
            "task_sync_queued_profile_jobs",
            side_effect=lambda: call_order.append("profile_sync") or {},
        ), mock.patch.object(
            self.scheduler,
            "task_export_to_dbs",
            side_effect=AssertionError("scan tick entered backend export"),
        ):
            self.scheduler.task_master_of_puppets()

        self.assertEqual(call_order, ["watchdog", "create_jobs", "profile_sync"])

    def test_profile_sync_changes_only_queued_job_tool_snapshot(self):
        """Regenerate queued familyless jobs while the active attempt finishes."""
        models, session, profile, _, states = self._routing_fixture()
        profile.scan_tool = "masscan"
        profile.detect_protocol = True
        profile.priority_retag_pending = True
        queued = models.Jobs(uid=str(uuid.uuid4()), job="192.0.2.1", scan_tool="nmap")
        active = models.Jobs(
            uid=str(uuid.uuid4()),
            job="192.0.2.2",
            scan_tool="nmap",
            active=True,
        )
        queued.targets.append(states[0].target)
        states[0].working = True
        states[0].target.working = True
        profile.jobs.extend([queued, active])
        session.commit()
        with mock.patch.object(self.scheduler.db, "session", session):
            summary = self.scheduler.task_sync_queued_profile_jobs()
        session.refresh(queued)
        session.refresh(active)
        self.assertEqual(summary["profiles_completed"], 1)
        self.assertFalse(profile.priority_retag_pending)
        self.assertTrue(queued.finished)
        self.assertTrue(queued.exported)
        self.assertFalse(states[0].working)
        self.assertFalse(states[0].target.working)
        self.assertTrue(active.active)
        self.assertFalse(active.finished)
        self.assertEqual((active.scan_tool, active.detect_protocol), ("nmap", False))

    def test_familyless_requeue_releases_sqlite_writer_between_batches(self):
        """Another connection can claim queued work before the backlog is drained."""
        directory = self.enterContext(
            tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        )
        path = Path(directory) / "jobs.db"
        models, session, profile, _, states = self._routing_fixture(f"sqlite:///{path}")
        with closing(sqlite3.connect(path)) as writer:
            self.assertEqual(
                writer.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",)
            )
        profile.scan_tool = "masscan"
        profile.priority_retag_pending = True
        cap = self.scheduler.FAMILYLESS_REQUEUE_BATCH_SIZE
        jobs = [
            models.Jobs(
                uid=str(uuid.uuid4()),
                job="example.org",
                scanprofile=profile,
                targets=[states[0].target],
            )
            for _ in range(cap + 2)
        ]
        session.add_all(jobs)
        session.commit()
        claimed_id, pending_id = jobs[-2].id, jobs[-1].id
        retire = self.scheduler._retire_familyless_batch
        batch_sizes = []

        def retire_with_competing_writer(profile_id, batch):
            count = retire(profile_id, batch)
            batch_sizes.append(count)
            if len(batch_sizes) == 1:
                with closing(sqlite3.connect(path, timeout=0)) as writer:
                    self.assertEqual(
                        writer.execute(
                            "SELECT COUNT(*) FROM jobs WHERE finished"
                        ).fetchone(),
                        (cap,),
                    )
                    self.assertEqual(
                        writer.execute(
                            "UPDATE jobs SET active=1 WHERE id=? AND finished=0",
                            (claimed_id,),
                        ).rowcount,
                        1,
                    )
                    writer.commit()
            return count

        with mock.patch.object(self.scheduler.db, "session", session):
            with mock.patch.object(
                self.scheduler,
                "_retire_familyless_batch",
                side_effect=retire_with_competing_writer,
            ):
                self.scheduler.task_sync_queued_profile_jobs()
            self.assertEqual(batch_sizes, [cap, 0])
            self.assertTrue(profile.priority_retag_pending)
            self.assertFalse(session.get(models.Jobs, pending_id).finished)
            self.scheduler.task_sync_queued_profile_jobs()
            self.assertTrue(session.get(models.Jobs, pending_id).finished)
            self.assertTrue(session.get(models.Jobs, claimed_id).active)
            self.assertFalse(session.get(models.Jobs, claimed_id).finished)
            self.assertTrue(states[0].working)
            self.assertTrue(states[0].target.working)
            self.assertFalse(profile.priority_retag_pending)

    def test_retired_slices_survive_partial_receipt_and_restart(self):
        """One late /24 report cannot complete a /20 with retired siblings."""
        apis = importlib.import_module("app.apis")
        directory = self.enterContext(
            tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        )
        models, session, profile, cycle, states = self._routing_fixture(
            f"sqlite:///{directory}/jobs.db"
        )
        state = states[0]
        state.target.value = "192.0.0.0/20"
        state.target.is_ip_cidr = True
        for other in states[1:]:
            other.target.active = False
        profile.current_cycle_id = cycle.id
        bot = models.Bots(
            uid="test",
            ip="192.0.2.1",
            country="ZZ",
            device_model="fixture",
            system_version="test",
            agent_version="test",
            has_masscan=True,
            masscan_ipv4=True,
        )
        session.add(bot)
        with mock.patch.object(self.scheduler.db, "session", session):
            self.scheduler._stage_jobs_for_profile(
                profile, [state], "80", "", cycle, max_jobs=16
            )
            session.commit()
            original = session.query(models.Jobs).order_by(models.Jobs.id).all()
            self.assertEqual(len(original), 16)
            ranges = {job.job for job in original}
            claimed_id = original[8].id
            profile.scan_tool = "masscan"
            profile.priority_retag_pending = True
            session.commit()
            retire = self.scheduler._retire_familyless_batch
            session_factory = sessionmaker(bind=session.get_bind())
            bot_id = bot.id

            def race(profile_id, batch):
                count = retire(profile_id, batch)
                if original[0].id in batch:
                    with (
                        session_factory() as agent,
                        mock.patch.object(self.scheduler.db, "session", agent),
                    ):
                        self.assertTrue(
                            apis._claim_job_for_bot(
                                claimed_id,
                                agent.get(models.Bots, bot_id),
                                self.scheduler.utcnow_naive(),
                            )
                        )
                        agent.commit()
                return count

            with mock.patch.object(
                self.scheduler, "_retire_familyless_batch", side_effect=race
            ):
                self.scheduler.task_sync_queued_profile_jobs()
            self.scheduler.task_sync_queued_profile_jobs()
            self.assertEqual(
                session.query(models.Jobs).filter_by(finished=True).count(), 15
            )
            state_id, profile_id, cycle_id = state.id, profile.id, cycle.id
        session.close()
        with (
            session_factory() as again,
            mock.patch.object(self.scheduler.db, "session", again),
        ):
            state = again.get(models.TargetScanStates, state_id)
            profile = again.get(models.ScanProfiles, profile_id)
            cycle = again.get(models.ScanProfileCycles, cycle_id)
            self.assertTrue(state.requeue_required)
            partial = again.get(models.Jobs, claimed_id)
            self.assertTrue(
                apis.claim_completed_job(
                    again, partial, self.scheduler.utcnow_naive(), 0
                )
            )
            apis._sync_completed_job_targets(again, partial)
            self.scheduler.reconcile_scanprofile_cycle(
                profile_id, cycle, prune_history=False
            )
            again.commit()
            self.assertEqual(cycle.status, "running")
            self.assertIsNone(state.last_scan)
            self.assertIsNone(state.target.last_scan)
            due = self.scheduler._load_due_states_for_profile(
                profile,
                self.scheduler.utcnow_naive(),
                512,
                cycle.max_target_id,
                cycle.started_at,
            )
            self.assertEqual([item.id for item in due], [state_id])
            self.scheduler._stage_jobs_for_profile(
                profile, due, "80", "", cycle, max_jobs=16
            )
            again.commit()
            replacements = (
                again.query(models.Jobs)
                .filter_by(scan_tool="masscan", scan_family="ipv4")
                .all()
            )
            self.assertEqual(len(replacements), 16)
            self.assertEqual({job.job for job in replacements}, ranges)
            self.assertFalse(state.requeue_required)
            for job in replacements:
                job.finished = True
                again.flush()
                apis._sync_completed_job_targets(again, job)
            self.scheduler.reconcile_scanprofile_cycle(
                profile_id, cycle, prune_history=False
            )
            self.assertEqual(cycle.status, "finished")
            self.assertIsNotNone(state.last_scan)

    def test_profile_deleted_between_batches_does_not_skip_other_profiles(self):
        """Deleting one profile during reconciliation leaves the next runnable."""
        directory = self.enterContext(
            tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        )
        models, session, profile, _, _ = self._routing_fixture(
            f"sqlite:///{directory}/jobs.db"
        )
        profile.scan_tool = "masscan"
        profile.priority = 4
        profile.priority_retag_pending = True
        other = models.ScanProfiles(
            name="Next", priority=3, priority_retag_pending=True
        )
        other_job = models.Jobs(uid="other", job="example.org", scanprofile=other)
        session.add(other_job)
        session.add_all(
            [
                models.Jobs(uid=f"old-{i}", job="example.org", scanprofile=profile)
                for i in range(10)
            ]
        )
        session.commit()
        retire = self.scheduler._retire_familyless_batch
        factory = sessionmaker(bind=session.get_bind())

        def delete_after_first(profile_id, batch):
            count = retire(profile_id, batch)
            if count:
                with factory() as admin:
                    admin.delete(admin.get(models.ScanProfiles, profile_id))
                    admin.commit()
            return count

        with (
            mock.patch.object(self.scheduler.db, "session", session),
            mock.patch.object(
                self.scheduler,
                "_retire_familyless_batch",
                side_effect=delete_after_first,
            ),
        ):
            self.scheduler.task_sync_queued_profile_jobs()
        self.assertEqual(other_job.priority, 3)
        self.assertFalse(other.priority_retag_pending)

    def test_familyless_requeue_restores_filtered_work_and_preserves_other_profile(
        self,
    ):
        """A requeued target stays busy while another profile is working on it."""
        models, session, profile, cycle, states = self._routing_fixture()
        profile.scan_tool = "masscan"
        profile.priority_retag_pending = True
        profile.apply_to_all = False
        profile.search_query = "port:80"
        profile.filter_revision = cycle.filter_revision = 1
        cycle.preparation_status = "queued"
        profile.current_cycle_id = cycle.id
        other_profile = models.ScanProfiles(name="Other", scan_cycle_minutes=60)
        target = states[2].target
        other_state = models.TargetScanStates(
            target=target, scanprofile=other_profile, working=True
        )
        job = models.Jobs(
            uid=str(uuid.uuid4()),
            job=target.value,
            scanprofile=profile,
            targets=[target],
            scan_tool="masscan",
        )
        job.scanprofile_cycle = cycle
        row = models.FilteredScanTargets(
            cycle=cycle,
            configured_target=target,
            target_kind="fqdn",
            target_value=target.value,
            ports="80,443",
            completed_ports="80",
            status="queued",
            job=job,
        )
        states[2].working = target.working = True
        session.add_all([row, other_state])
        session.commit()
        with mock.patch.object(self.scheduler.db, "session", session):
            self.scheduler.task_sync_queued_profile_jobs()
            self.scheduler.task_sync_queued_profile_jobs()
        rows = (
            session.query(models.FilteredScanTargets)
            .order_by(models.FilteredScanTargets.scan_family)
            .all()
        )
        self.assertEqual(
            [
                (r.scan_family, r.job_id, r.status, r.ports, r.completed_ports)
                for r in rows
            ],
            [(family, None, "pending", "80,443", "80") for family in ("ipv4", "ipv6")],
        )
        self.assertEqual(cycle.preparation_status, "ready")
        self.assertFalse(states[2].working)
        self.assertTrue(other_state.working)
        self.assertTrue(target.working)

        with (
            mock.patch.object(self.scheduler.db, "session", session),
            mock.patch.object(self.scheduler, "FilteredWorkStore") as store,
            mock.patch.object(
                self.scheduler, "_available_masscan_families"
            ) as families,
        ):
            store.return_value.iter_groups.return_value = []
            store.return_value.empty.return_value = True
            families.return_value = ("ipv4",)
            self.assertEqual(
                self.scheduler._stage_filtered_jobs(profile, cycle, "", 8), 1
            )
            self.scheduler.reconcile_scanprofile_cycle(
                profile.id, cycle, prune_history=False
            )
            self.assertEqual(
                (cycle.status, cycle.preparation_status), ("running", "ready")
            )
            families.return_value = ("ipv4", "ipv6")
            self.assertEqual(
                self.scheduler._stage_filtered_jobs(profile, cycle, "", 8), 1
            )
            self.assertEqual(
                self.scheduler._stage_filtered_jobs(profile, cycle, "", 8), 0
            )
            for row in rows:
                self.assertEqual(row.status, "queued")
                self.assertEqual(row.job.scan_family, row.scan_family)
                self.assertEqual(row.job.job, target.value)
                self.assertEqual(row.job.scan_ports, row.ports)
                row.job.finished = True
                row.status = "completed"
            self.scheduler.reconcile_scanprofile_cycle(
                profile.id, cycle, prune_history=False
            )
            self.assertEqual(
                (cycle.status, cycle.completed_target_count, cycle.target_count),
                ("finished", 2, 2),
            )

    def test_filtered_kvrocks_replay_adopts_matching_sql_work(self):
        """A target restored in both stores must reference one executable job."""
        models, session, profile, cycle, states = self._routing_fixture()
        profile.apply_to_all = False
        profile.search_query = "port:80"
        profile.filter_revision = cycle.filter_revision = 1
        cycle.preparation_status = "ready"
        target = states[2].target
        old = models.FilteredScanTargets(
            cycle=cycle,
            configured_target=target,
            target_kind="fqdn",
            target_value=target.value,
            ports="80",
        )
        session.add(old)
        session.commit()
        member = json.dumps(
            {
                "target_id": target.id,
                "value": target.value,
                "kind": "fqdn",
                "family": None,
            }
        )
        with (
            mock.patch.object(self.scheduler.db, "session", session),
            mock.patch.object(self.scheduler, "FilteredWorkStore") as store,
        ):
            store.return_value.iter_groups.return_value = [
                ("g", {"ports": "80", "kind": "fqdn", "family": None})
            ]
            store.return_value.peek.side_effect = [[member], [], [member], []]
            store.return_value.empty.return_value = True
            for expected in [1, 0]:
                self.assertEqual(
                    self.scheduler._stage_filtered_jobs(profile, cycle, "", 2), expected
                )
        self.assertEqual(session.query(models.Jobs).one().id, old.job_id)
        self.assertEqual(old.status, "queued")

    def test_due_state_query_applies_cycle_target_boundary(self):
        """Targets above current cycle high-water mark remain for next cycle."""
        session = mock.Mock()
        session.execute.return_value.fetchall.return_value = []
        profile = SimpleNamespace(
            id=7,
            scan_cycle_minutes=60,
            apply_to_all=True,
        )

        with mock.patch.object(self.scheduler.db, "session", session):
            states = self.scheduler._load_due_states_for_profile(
                profile,
                datetime(2026, 8, 20, 12, 0, 0),
                state_limit=256,
                max_target_id=123,
                cycle_started_at=datetime(2026, 8, 19, 12, 0, 0),
            )

        self.assertEqual(states, [])
        self.assertEqual(session.execute.call_count, 3)
        requeue_call, never_scanned_call, expired_call = session.execute.call_args_list
        never_scanned_sql, never_scanned_params = never_scanned_call.args
        expired_sql, expired_params = expired_call.args
        self.assertIn("t.id <= :max_target_id", str(never_scanned_sql))
        self.assertIn("tss.last_scan IS NULL", str(never_scanned_sql))
        self.assertIn("tss.last_scan <= :cutoff", str(expired_sql))
        self.assertIn("tss.last_scan < :cycle_started_at", str(expired_sql))
        self.assertNotIn("CASE", str(never_scanned_sql))
        self.assertNotIn("CASE", str(expired_sql))
        self.assertEqual(never_scanned_params["max_target_id"], 123)
        self.assertEqual(expired_params["max_target_id"], 123)

        connection = sqlite3.connect(":memory:")
        try:
            connection.executescript("""
                CREATE TABLE targets (
                    id INTEGER PRIMARY KEY,
                    active BOOLEAN NOT NULL
                );
                CREATE TABLE target_scan_states (
                    id INTEGER PRIMARY KEY,
                    target_id INTEGER NOT NULL,
                    scanprofile_id INTEGER NOT NULL,
                    working BOOLEAN DEFAULT 0,
                    requeue_required BOOLEAN NOT NULL DEFAULT 0,
                    last_scan DATETIME
                );
                CREATE INDEX idx_target_state_requeue ON target_scan_states(requeue_required, scanprofile_id, working, target_id) WHERE requeue_required = 1;
                CREATE INDEX idx_target_scan_states_due
                    ON target_scan_states(
                        scanprofile_id,
                        working,
                        last_scan,
                        target_id
                    );
                """)
            query, params = requeue_call.args
            requeue_plan = connection.execute(
                f"EXPLAIN QUERY PLAN {query}", params
            ).fetchall()
            self.assertIn("idx_target_state_requeue", str(requeue_plan))
            for sql_clause, params in (
                (never_scanned_sql, never_scanned_params),
                (expired_sql, expired_params),
            ):
                plan = " ".join(
                    row[3]
                    for row in connection.execute(
                        f"EXPLAIN QUERY PLAN {sql_clause}", params
                    )
                )
                self.assertIn("idx_target_scan_states_due", plan)
                self.assertNotIn("TEMP B-TREE", plan)
        finally:
            connection.close()

    def test_long_cycle_excludes_completed_targets_and_drains_existing_jobs(self):
        """A cycle longer than the rescan delay drains, survives restart and closes."""
        models = importlib.import_module("app.models")
        engine = create_engine("sqlite:///:memory:")
        self.addCleanup(engine.dispose)
        models.ScanProfiles.metadata.create_all(engine)
        session = sessionmaker(bind=engine)()
        self.addCleanup(session.close)
        now = datetime(2026, 9, 21, 12)
        started_at = datetime(2026, 8, 19, 7, 41)
        profile = models.ScanProfiles(
            id=7,
            name="Common Web",
            scan_cycle_minutes=1440,
            apply_to_all=True,
            current_cycle_id=20,
        )
        cycle = models.ScanProfileCycles(
            id=20,
            scanprofile=profile,
            started_at=started_at,
            status="running",
            max_target_id=5,
        )
        states = [
            models.TargetScanStates(
                target=models.Targets(id=number, value=f"192.0.2.{number}"),
                scanprofile=profile,
                last_scan=last_scan,
                working=number == 5,
            )
            for number, last_scan in enumerate(
                [
                    started_at + timedelta(days=1),
                    started_at,
                    started_at - timedelta(days=1),
                    None,
                    started_at + timedelta(days=1),
                ],
                start=1,
            )
        ]
        jobs = [
            models.Jobs(
                uid=f"cycle-drain-{number}",
                job="192.0.2.5",
                scanprofile=profile,
                scanprofile_cycle=cycle,
                targets=[states[4].target],
                active=bool(number),
                finished=False,
            )
            for number in range(2)
        ]
        session.add_all([cycle, *states, *jobs])
        session.commit()

        with mock.patch.object(self.scheduler.db, "session", session):
            # Expired completed targets and the exact start boundary stay excluded.
            # Repeat with explicit profile membership and after reloading DB state.
            for apply_to_all in (True, False):
                profile.apply_to_all = apply_to_all
                profile.targets = [state.target for state in states]
                session.commit()
                session.expire_all()
                due = self.scheduler._load_due_states_for_profile(
                    profile,
                    now,
                    256,
                    cycle.max_target_id,
                    cycle.started_at,
                )
                self.assertEqual([state.target_id for state in due], [4, 3])

            # The remaining first-pass scans finish, while old repeated jobs drain.
            for state in due:
                state.last_scan = now
            session.commit()
            self.assertEqual(
                self.scheduler._load_due_states_for_profile(
                    profile,
                    now,
                    256,
                    cycle.max_target_id,
                    cycle.started_at,
                ),
                [],
            )
            self.scheduler.reconcile_scanprofile_cycle(
                profile.id,
                cycle=cycle,
                now=now,
                prune_history=False,
            )
            self.assertEqual(cycle.status, "running")
            self.assertEqual(cycle.completed_target_count, 4)
            self.assertEqual(cycle._job_blocker_counts(), (1, 1))

            jobs[0].finished = True
            session.commit()
            self.scheduler.reconcile_scanprofile_cycle(
                profile.id,
                cycle=cycle,
                now=now,
                prune_history=False,
            )
            self.assertEqual(cycle.status, "running")

            jobs[1].finished = True
            states[4].working = False
            states[4].last_scan = now
            session.commit()
            self.scheduler.reconcile_scanprofile_cycle(
                profile.id,
                cycle=cycle,
                now=now,
                prune_history=False,
            )
            self.assertEqual(cycle.status, "finished")
            self.assertEqual(cycle.completed_target_count, 5)
            self.assertIsNone(profile.current_cycle_id)
            self.assertEqual(session.query(models.Jobs).count(), 2)

            # Next-cycle eligibility still uses each target's 24-hour rescan delay.
            due = self.scheduler._load_due_states_for_profile(
                profile,
                now,
                256,
                cycle.max_target_id,
            )
            self.assertEqual([state.target_id for state in due], [2, 1])

    def test_large_ipv4_target_is_split_directly_into_atomic_24_jobs(self):
        """A /16 becomes 256 /24 jobs without losing part of the target."""
        target = SimpleNamespace(id=1, value="8.8.0.0/16")
        state = SimpleNamespace(id=1, target=target)

        range_chunks, small_ranges, hostname_records = (
            self.scheduler._classify_due_states_for_chunks(
                [state],
                max_large_range_jobs=1,
            )
        )

        self.assertEqual(len(range_chunks), 256)
        self.assertEqual(range_chunks[0]["cidrs"], ["8.8.0.0/24"])
        self.assertEqual(range_chunks[-1]["cidrs"], ["8.8.255.0/24"])
        self.assertEqual(small_ranges, [])
        self.assertEqual(hostname_records, [])

    def test_unknown_suffix_hostname_does_not_enter_ip_network_parser(self):
        """Stored hostnames remain schedulable after suffix data changes."""
        hostname = SimpleNamespace(id=2, value="com.unrwa.encd")
        invalid = SimpleNamespace(id=3, value="-sV")
        ip_targets = [
            SimpleNamespace(id=4, value="8.8.8.8"),
            SimpleNamespace(id=5, value="2606:4700:4700::1111"),
            SimpleNamespace(id=6, value="8.8.8.0/30"),
            SimpleNamespace(id=7, value="2001:4860::/126"),
        ]
        states = [
            SimpleNamespace(id=2, target=hostname),
            SimpleNamespace(id=3, target=invalid),
        ] + [SimpleNamespace(id=target.id, target=target) for target in ip_targets]
        with self.assertLogs("flask_appbuilder", level="WARNING") as logs:
            ranges, small, hosts = self.scheduler._classify_due_states_for_chunks(
                states
            )
        self.assertEqual(ranges, [])
        self.assertEqual(
            [record["target"].value for record in small],
            [target.value for target in ip_targets],
        )
        self.assertEqual([len(record["ips"]) for record in small], [1, 1, 4, 4])
        self.assertEqual(hosts[0]["hosts"], ["com.unrwa.encd"])
        self.assertEqual(len(hosts), 1)
        self.assertIn("Skipping invalid target id=3", logs.output[0])

    def test_large_ipv4_target_queues_all_256_jobs_as_one_atomic_target(self):
        """The soft one-job limit cannot leave a /16 only partly scheduled."""

        class FakeJob:  # pylint: disable=too-few-public-methods
            """Minimal job object used to inspect scheduler staging."""

            def __init__(self):
                """Provide the init test fixture."""
                self.targets = []

        profile = SimpleNamespace(
            id=7,
            name="profile",
            priority=2,
            scan_tool="nmap",
            nmap_additional_params="-4",
        )
        target = SimpleNamespace(id=1, value="8.8.0.0/16", working=False)
        state = SimpleNamespace(id=1, target=target, working=False)
        session = mock.Mock()

        with mock.patch.object(self.scheduler, "Jobs", FakeJob), mock.patch.object(
            self.scheduler.db, "session", session
        ):
            summary = self.scheduler._stage_jobs_for_profile(
                profile,
                [state],
                "80",
                "",
                SimpleNamespace(id=3),
                max_jobs=1,
            )

        queued_jobs = [call.args[0] for call in session.add.call_args_list]
        self.assertEqual(summary["range_jobs"], 256)
        self.assertEqual(len(queued_jobs), 256)
        self.assertEqual(queued_jobs[0].job, "8.8.0.0/24")
        self.assertEqual(queued_jobs[-1].job, "8.8.255.0/24")
        self.assertTrue(target.working)
        self.assertTrue(state.working)

    def test_fqdn_transaction_builds_one_full_256_host_job(self):
        """One bounded transaction yields one complete FQDN job."""
        hostname_records = []
        for index in range(self.scheduler.DEFAULT_QUEUE_STATE_BATCH_SIZE):
            hostname_records.append(
                {
                    "hosts": [f"host-{index}.example"],
                    "targets": [SimpleNamespace(id=index)],
                    "states": [SimpleNamespace(id=index)],
                }
            )
        hostname_chunks = []

        added = self.scheduler._merge_hostnames_into_chunks(
            hostname_records,
            hostname_chunks,
            max_chunks=1,
        )

        self.assertEqual(added, 1)
        self.assertEqual(len(hostname_chunks), 1)
        self.assertEqual(
            len(hostname_chunks[0]["hosts"]),
            self.scheduler.JOB_TARGET_CHUNK_SIZE,
        )

    def test_state_sync_commits_even_when_every_state_already_exists(self):
        """A no-op state search never starts a SQLite write transaction."""
        session = mock.Mock()
        session.execute.return_value.fetchall.return_value = []
        session.query.return_value.filter.return_value.order_by.return_value.all.return_value = (
            []
        )

        with mock.patch.object(self.scheduler.db, "session", session):
            inserted = self.scheduler._sync_missing_scan_states()

        self.assertEqual(inserted, 0)
        self.assertEqual(session.commit.call_count, 2)
        executed_sql = [str(call.args[0]) for call in session.execute.call_args_list]
        self.assertTrue(executed_sql)
        self.assertTrue(all("INSERT" not in sql.upper() for sql in executed_sql))

    def test_state_sync_closes_read_before_bounded_insert(self):
        """Missing-state discovery cannot retain a snapshot into its write."""
        session = mock.Mock()
        select_result = mock.Mock()
        select_result.fetchall.return_value = [(10, 7)]
        insert_result = mock.Mock(rowcount=1)
        events = []

        def execute(statement, _params):
            """Provide the execute test fixture."""
            operation = str(statement).strip().split(None, 1)[0].upper()
            events.append(operation)
            return select_result if operation == "SELECT" else insert_result

        session.execute.side_effect = execute
        session.commit.side_effect = lambda: events.append("COMMIT")
        session.query.return_value.filter.return_value.order_by.return_value.all.return_value = (
            []
        )

        with mock.patch.object(self.scheduler.db, "session", session):
            inserted = self.scheduler._sync_missing_scan_states()

        self.assertEqual(inserted, 1)
        self.assertEqual(events[:4], ["SELECT", "COMMIT", "INSERT", "COMMIT"])

    def test_profile_rotation_follows_query_order_instead_of_numeric_id(self):
        """Time-bounded ticks resume after the prior priority-ordered profile."""
        profiles = [
            SimpleNamespace(id=9),
            SimpleNamespace(id=1),
            SimpleNamespace(id=2),
        ]
        previous_cursor = self.scheduler.db.app.config.get(
            "scheduler_profile_cursor_id"
        )
        self.scheduler.db.app.config["scheduler_profile_cursor_id"] = 9
        try:
            rotated = self.scheduler._rotate_profiles_for_tick(profiles)
        finally:
            self.scheduler.db.app.config["scheduler_profile_cursor_id"] = (
                previous_cursor
            )

        self.assertEqual([profile.id for profile in rotated], [1, 2, 9])

    def _run_queue_refill_fixture(self, masscan_due, queued_tool, elapsed):
        """Run one scheduler tick using real SQL queues and simulated time."""
        models = importlib.import_module("app.models")
        engine = create_engine("sqlite:///:memory:")
        self.addCleanup(engine.dispose)
        models.Model.metadata.create_all(engine)
        config = {
            "scheduler_profile_cursor_id": 0,
            "SCHEDULER_QUEUE_TARGET_JOBS_PER_PROFILE": 6,
            "SCHEDULER_QUEUE_STATE_BATCH_SIZE": 1,
            "SCHEDULER_QUEUE_MAX_NEW_JOBS_PER_TICK": 4,
            "SCHEDULER_QUEUE_TIME_BUDGET_SECONDS": 45,
        }
        with sessionmaker(bind=engine)() as session:
            port = models.Ports(
                value=443, name="https", proto=models.Protos(value="tcp", name="tcp")
            )
            for tool, priority, due in (("nmap", 4, 6), ("masscan", 2, masscan_due)):
                profile = models.ScanProfiles(
                    name=tool,
                    scan_tool=tool,
                    priority=priority,
                    scan_enabled=True,
                    scan_cycle_minutes=60,
                )
                profile.ports.append(port)
                profile.targets.extend(
                    models.Targets(value=f"{tool}-{index}.example.org")
                    for index in range(due)
                )
                session.add(profile)
            session.add(
                models.Bots(
                    uid=str(uuid.uuid4()),
                    ip="192.0.2.10",
                    country="LU",
                    device_model="test",
                    system_version="test",
                    agent_version="test",
                    has_masscan=True,
                    masscan_ipv4=True,
                )
            )
            if queued_tool:
                session.add_all(
                    models.Jobs(
                        uid=str(uuid.uuid4()),
                        job="queued.example.org",
                        scan_tool=queued_tool,
                        scan_family="ipv6" if queued_tool == "masscan" else None,
                    )
                    for _ in range(6)
                )
            session.commit()

            clock = SimpleNamespace(now=0)
            stage_jobs = self.scheduler._stage_jobs_for_profile

            def stage_at_time(profile, *args, **kwargs):
                """Charge simulated time to the Nmap stage."""
                if profile.scan_tool == "nmap":
                    clock.now = elapsed
                return stage_jobs(profile, *args, **kwargs)

            with (
                mock.patch.object(self.scheduler.db, "session", session),
                mock.patch.dict(self.scheduler.db.app.config, config),
                mock.patch.object(
                    self.scheduler, "_should_run_orphan_state_release", return_value=False
                ),
                mock.patch.object(
                    self.scheduler, "_stage_jobs_for_profile", side_effect=stage_at_time
                ),
                mock.patch.object(
                    self.scheduler.time, "perf_counter", side_effect=lambda: clock.now
                ),
            ):
                summary = self.scheduler.task_create_jobs()
            created = (
                session.query(models.Jobs.scan_tool)
                .filter(models.Jobs.scanprofile_id.isnot(None))
                .order_by(models.Jobs.id)
                .all()
            )
            return [tool for (tool,) in created], summary

    def test_queue_refill_shares_jobs_and_time_between_scanners(self):
        """Both eligible scanners get a turn and unused budget can be reused."""
        both = ["nmap", "nmap", "masscan", "masscan"]
        for case, masscan_due, queued_tool, elapsed, expected in (
            ("both empty", 6, None, 0, both),
            ("masscan empty", 6, "nmap", 0, ["masscan"] * 4),
            ("masscan IPv6 jobs with an IPv4 agent", 6, "masscan", 0, both),
            ("masscan idle", 0, None, 0, ["nmap"] * 4),
            ("nmap time slice", 6, None, 23, ["nmap"] + ["masscan"] * 3),
        ):
            with self.subTest(case=case):
                created, summary = self._run_queue_refill_fixture(
                    masscan_due, queued_tool, elapsed
                )
                self.assertEqual(created, expected)
                self.assertEqual(summary["jobs_created"], 4)
                self.assertEqual(summary["profiles_with_jobs"], len(set(expected)))

    def test_queue_generation_yields_after_one_committed_profile_batch(self):
        """An expired time budget preserves completed work and defers the rest."""
        profiles = [
            SimpleNamespace(
                id=9,
                name="high",
                priority=3,
                scan_cycle_minutes=60,
                apply_to_all=True,
                scan_enabled=True,
                nmap_additional_params=None,
            ),
            SimpleNamespace(
                id=1,
                name="normal",
                priority=2,
                scan_cycle_minutes=60,
                apply_to_all=True,
                scan_enabled=True,
                nmap_additional_params=None,
            ),
        ]
        cycle = SimpleNamespace(
            max_target_id=100, status="running", started_at=datetime(2026, 8, 19)
        )
        session = mock.MagicMock()
        session.query.return_value.order_by.return_value.all.return_value = profiles
        config_values = {
            "SCHEDULER_QUEUE_TARGET_JOBS_PER_PROFILE": 256,
            "SCHEDULER_QUEUE_STATE_BATCH_SIZE": 4096,
            "SCHEDULER_QUEUE_MAX_NEW_JOBS_PER_TICK": 1024,
            "SCHEDULER_QUEUE_TIME_BUDGET_SECONDS": 45,
        }
        previous_cursor = self.scheduler.db.app.config.get(
            "scheduler_profile_cursor_id"
        )
        self.scheduler.db.app.config["scheduler_profile_cursor_id"] = 0
        try:
            with mock.patch.object(
                self.scheduler.db, "session", session
            ), mock.patch.object(
                self.scheduler, "_should_run_orphan_state_release", return_value=False
            ), mock.patch.object(
                self.scheduler, "_sync_missing_scan_states", return_value=0
            ), mock.patch.object(
                self.scheduler,
                "_get_scheduler_int_config",
                side_effect=lambda name, _default, minimum=1: max(
                    config_values[name], minimum
                ),
            ), mock.patch.object(
                self.scheduler, "_get_waiting_job_counts", return_value=({}, {})
            ), mock.patch.object(
                self.scheduler, "_serialize_profile_ports", return_value="80"
            ), mock.patch.object(
                self.scheduler, "_serialize_profile_nses", return_value=""
            ), mock.patch.object(
                self.scheduler, "get_running_scanprofile_cycle", return_value=cycle
            ), mock.patch.object(
                self.scheduler, "reconcile_scanprofile_cycle", return_value=cycle
            ) as reconcile_cycle, mock.patch.object(
                self.scheduler,
                "_load_due_states_for_profile",
                return_value=[SimpleNamespace(id=1)],
            ), mock.patch.object(
                self.scheduler, "get_or_create_running_cycle", return_value=cycle
            ), mock.patch.object(
                self.scheduler,
                "_stage_jobs_for_profile",
                return_value={
                    "scheduled_states": 256,
                    "unsupported_state_ids": set(),
                    "range_jobs": 1,
                    "host_jobs": 0,
                },
            ) as stage_jobs, mock.patch.object(
                self.scheduler,
                "_queue_time_budget_reached",
                side_effect=lambda _deadline, jobs_created: jobs_created > 0,
            ):
                summary = self.scheduler.task_create_jobs()
        finally:
            self.scheduler.db.app.config["scheduler_profile_cursor_id"] = (
                previous_cursor
            )

        self.assertEqual(summary["jobs_created"], 1)
        self.assertTrue(summary["time_budget_exhausted"])
        stage_jobs.assert_called_once()
        self.assertFalse(reconcile_cycle.call_args.kwargs["prune_history"])
        self.assertEqual(session.commit.call_count, 2)

    def test_queue_generation_commits_every_256_state_batch(self):
        """Result writers get a transaction boundary between queue batches."""
        profile = SimpleNamespace(
            id=9,
            name="high",
            priority=3,
            scan_cycle_minutes=60,
            apply_to_all=True,
            scan_enabled=True,
            nmap_additional_params=None,
        )
        cycle = SimpleNamespace(
            max_target_id=100, status="running", started_at=datetime(2026, 8, 19)
        )
        session = mock.MagicMock()
        session.query.return_value.order_by.return_value.all.return_value = [profile]
        config_values = {
            "SCHEDULER_QUEUE_TARGET_JOBS_PER_PROFILE": 2,
            # Simulate a stale production value from the earlier implementation.
            "SCHEDULER_QUEUE_STATE_BATCH_SIZE": 4096,
            "SCHEDULER_QUEUE_MAX_NEW_JOBS_PER_TICK": 10,
            "SCHEDULER_QUEUE_TIME_BUDGET_SECONDS": 45,
        }
        previous_cursor = self.scheduler.db.app.config.get(
            "scheduler_profile_cursor_id"
        )
        self.scheduler.db.app.config["scheduler_profile_cursor_id"] = 0
        try:
            with mock.patch.object(
                self.scheduler.db, "session", session
            ), mock.patch.object(
                self.scheduler, "_should_run_orphan_state_release", return_value=False
            ), mock.patch.object(
                self.scheduler, "_sync_missing_scan_states", return_value=0
            ), mock.patch.object(
                self.scheduler,
                "_get_scheduler_int_config",
                side_effect=lambda name, _default, minimum=1: max(
                    config_values[name], minimum
                ),
            ), mock.patch.object(
                self.scheduler, "_get_waiting_job_counts", return_value=({}, {})
            ), mock.patch.object(
                self.scheduler, "_serialize_profile_ports", return_value="80"
            ), mock.patch.object(
                self.scheduler, "_serialize_profile_nses", return_value=""
            ), mock.patch.object(
                self.scheduler, "get_running_scanprofile_cycle", return_value=cycle
            ), mock.patch.object(
                self.scheduler, "reconcile_scanprofile_cycle", return_value=cycle
            ), mock.patch.object(
                self.scheduler,
                "_load_due_states_for_profile",
                return_value=[SimpleNamespace(id=1)],
            ) as load_states, mock.patch.object(
                self.scheduler,
                "_stage_jobs_for_profile",
                return_value={
                    "scheduled_states": 256,
                    "unsupported_state_ids": set(),
                    "range_jobs": 0,
                    "host_jobs": 1,
                },
            ) as stage_jobs, mock.patch.object(
                self.scheduler,
                "_queue_time_budget_reached",
                return_value=False,
            ):
                with self.assertLogs("flask_appbuilder", level="INFO") as logs:
                    summary = self.scheduler.task_create_jobs()
        finally:
            self.scheduler.db.app.config["scheduler_profile_cursor_id"] = (
                previous_cursor
            )

        self.assertEqual(summary["jobs_created"], 2)
        generation_logs = "\n".join(logs.output)
        self.assertIn(
            "jobs_generated=1 range_jobs=0 host_jobs=1",
            generation_logs,
        )
        self.assertIn("queue=2/2 tick_jobs=2/10", generation_logs)
        self.assertEqual(stage_jobs.call_count, 2)
        self.assertTrue(
            all(
                call.kwargs["cycle_started_at"] == cycle.started_at
                for call in load_states.call_args_list
            )
        )
        self.assertEqual(session.commit.call_count, 3)
        self.assertEqual(
            [call.args[2] for call in load_states.call_args_list],
            [self.scheduler.JOB_TARGET_CHUNK_SIZE] * 2,
        )
        self.assertEqual(
            [call.kwargs["max_jobs"] for call in stage_jobs.call_args_list],
            [2, 1],
        )
        self.assertEqual(session.no_autoflush.__enter__.call_count, 3)

    def _resume_export_fixture(self, context, task_uid, jobs):
        """Check status against the supplied rows and an empty successor queue."""
        with (
            mock.patch.object(
                self.scheduler, "_load_export_job_states", return_value=jobs
            ),
            mock.patch.object(
                self.scheduler,
                "_advance_new_meili_export",
                return_value=self.scheduler._export_summary(0),
            ),
            mock.patch.object(
                self.scheduler, "_build_export_context", return_value=context
            ),
            mock.patch.object(self.scheduler, "_persist_meili_export_states"),
            mock.patch("app.utils.index_activity.monitor_for", return_value=None),
        ):
            return self.scheduler._resume_persisted_export(
                context.meili_idx, [task_uid]
            )

    def test_persisted_pending_task_never_writes_kvrocks(self):
        """Queued task remains attached to job without Kvrocks mutation."""
        meili_index = mock.Mock()
        kvrocks_index = mock.Mock()
        meili_index.get_task.return_value = SimpleNamespace(
            status="enqueued",
            error=None,
        )
        job_state = {
            "id": 1,
            "uid": "job-one",
            "exported": False,
            "task_uid": 42,
            "submitted": 1,
            "total": 1,
        }

        result = self._resume_export_fixture(
            self._export_context(meili_index, kvrocks_index),
            42,
            [job_state],
        )

        self.assertEqual(result["meili_tasks_pending"], 1)
        self.assertEqual(job_state["task_uid"], 42)
        self.assertFalse(job_state["exported"])
        meili_index.add_documents.assert_not_called()
        kvrocks_index.add_documents_batch.assert_not_called()

    def test_new_task_is_persisted_without_polling_or_kvrocks(self):
        """Submission yields immediately so export cannot occupy the scheduler."""
        meili_index = mock.Mock()
        kvrocks_index = mock.Mock()
        meili_index.add_documents.return_value = SimpleNamespace(task_uid=45)
        job_state = {
            "id": 1,
            "uid": "job-one",
            "exported": False,
            "task_uid": None,
            "submitted": 1,
            "total": 1,
        }
        batch_state = {
            "documents": [{"id": "one"}],
            "jobs": [job_state],
            "ready_documents": 0,
            "ready_jobs": 0,
        }
        persisted_task_uids = []

        def persist(states):
            """Provide the persist test fixture."""
            persisted_task_uids.append(states[0]["task_uid"])

        with mock.patch.object(
            self.scheduler,
            "_persist_meili_export_states",
            side_effect=persist,
        ):
            summary = self.scheduler._submit_meili_export_batch(
                self._export_context(meili_index, kvrocks_index),
                1,
                batch_state,
            )

        self.assertEqual(persisted_task_uids, [None, 45])
        self.assertEqual(job_state["task_uid"], 45)
        self.assertEqual(summary["meili_tasks_pending"], 1)
        self.assertEqual(summary["documents_submitted"], 1)
        self.assertEqual(summary["documents_integrated"], 0)
        meili_index.get_task.assert_not_called()
        kvrocks_index.add_documents_batch.assert_not_called()

    def test_export_counts_scanner_json_and_split_documents(self):
        """Count raw scan records and port splits before parser filtering."""
        with tempfile.TemporaryDirectory() as directory:
            result_dir = Path(directory) / "a"
            result_dir.mkdir()
            reports = [
                {
                    "addr": "1.1.1.1",
                    "ports": [{"portid": "80"}, {"portid": "443"}],
                },
                {"addr": "192.0.2.1", "ports": [{"portid": "80"}]},
            ]
            archive = result_dir / "a-job.json"
            original = json.dumps(reports)
            archive.write_text(original, encoding="utf-8")
            context = self.scheduler.ExportContext(
                meili_idx=mock.Mock(),
                kvrocks_idx=mock.Mock(),
                input_dir=directory,
                parser_config={},
                active_tag_rules=[{"tags": ["test:rule"]}],
            )
            counters = {
                "scanner_json_files_read": 0,
                "scan_results_read": 0,
                "port_documents_split": 0,
            }
            with mock.patch.object(
                self.scheduler,
                "_export_index_fields",
                wraps=self.scheduler._export_index_fields,
            ) as extract:
                sources = self.scheduler._load_job_export_documents(
                    context, "a-job", validate_fields=True, counters=counters
                )
                self.assertEqual(
                    extract.call_args_list, [mock.call(s, {}) for s in sources]
                )
                extract.reset_mock()
                replay = self.scheduler._load_job_export_documents(
                    context, "a-job", validate_fields=False
                )
                extract.assert_not_called()
            self.assertEqual(replay, sources)
            self.assertEqual(
                sources, self.scheduler._split_scan_result_by_port(reports[0])
            )
            self.assertEqual(archive.read_text(encoding="utf-8"), original)

        self.assertEqual(counters["scanner_json_files_read"], 1)
        self.assertEqual(counters["scan_results_read"], 2)
        self.assertEqual(counters["port_documents_split"], 3)
        self.assertEqual(len(sources), 2)

    def test_reject_malformed_certificate_before_meili_submission(self):
        """Structural validation still runs before a task is queued."""
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory, "a", "a-job.json")
            archive.parent.mkdir()
            archive.write_text(
                json.dumps(
                    {
                        "addr": "1.1.1.1",
                        "ports": [
                            {
                                "portid": "443",
                                "scripts": [{"id": "ssl-cert", "issuer": "malformed"}],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            context = self.scheduler.ExportContext(
                mock.Mock(), mock.Mock(), directory, {}, []
            )
            with self.assertRaises((AttributeError, TypeError)):
                self.scheduler._prepare_meili_export_batch(
                    context, [{"id": 1, "uid": "a-job", "total": None, "submitted": 0}]
                )
            context.meili_idx.add_documents.assert_not_called()
            self.assertTrue(archive.exists())

    def test_export_summary_includes_pending_scanner_json_files(self):
        """Report the durable backlog separately from files read this tick."""
        session = mock.Mock()
        queue = session.query.return_value.filter.return_value
        queue.with_entities.return_value.scalar.return_value = 7
        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(
            self.scheduler, "_build_export_context", return_value=mock.Mock()
        ), mock.patch.object(
            self.scheduler, "_load_pending_meili_task_uids", return_value=[]
        ), mock.patch.object(
            self.scheduler,
            "_advance_new_meili_export",
            return_value=self.scheduler._export_summary(0),
        ):
            summary = self.scheduler.task_export_to_dbs()

        self.assertEqual(summary["scanner_json_files_pending"], 7)
        self.assertEqual(summary["scanner_json_files_read"], 0)
        self.assertEqual(summary["documents_integrated"], 0)

    def test_empty_export_tick_does_not_reset_reconciliation_idle_time(self):
        """No queued tasks or loaded jobs means no foreground ingestion lease."""
        session = mock.Mock()
        queue = session.query.return_value.filter.return_value
        queue.first.return_value = None
        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(
            self.scheduler, "_build_export_context"
        ) as build_context, mock.patch.object(
            self.scheduler, "_load_pending_meili_task_uids"
        ) as pending_tasks, mock.patch.object(
            self.scheduler, "_load_export_job_states"
        ) as load_jobs, mock.patch(
            "app.utils.index_activity.monitor_for"
        ) as monitor:
            summary = self.scheduler.task_export_to_dbs()
        build_context.assert_not_called()
        pending_tasks.assert_not_called()
        load_jobs.assert_not_called()
        queue.with_entities.assert_not_called()
        monitor.assert_not_called()
        self.assertEqual(summary, self.scheduler._export_summary(0))
        session.remove.assert_called_once_with()

    def test_loaded_export_has_priority_even_after_empty_backlog_count(self):
        """Use the actual loaded batch so new arrivals cannot miss priority."""
        session = mock.Mock()
        queue = session.query.return_value.filter.return_value
        queue.with_entities.return_value.scalar.return_value = 0
        states = [{"uid": "arrived-after-count"}]
        with mock.patch.object(
            self.scheduler.db, "session", session
        ), mock.patch.object(
            self.scheduler, "_build_export_context", return_value=mock.Mock()
        ), mock.patch.object(
            self.scheduler, "_load_pending_meili_task_uids", return_value=[]
        ), mock.patch.object(
            self.scheduler, "_load_export_job_states", return_value=states
        ), mock.patch(
            "app.utils.index_activity.monitor_for"
        ) as monitor, mock.patch.object(
            self.scheduler, "_prepare_meili_export_batch"
        ) as prepare, mock.patch.object(
            self.scheduler,
            "_submit_meili_export_batch",
            return_value=self.scheduler._export_summary(1),
        ):

            def preparing(_context, loaded, *, lookahead):
                """Provide the preparing test fixture."""
                monitor.return_value.begin.assert_called_once_with("ingestion", None)
                monitor.return_value.begin.return_value.finish.assert_not_called()
                self.assertFalse(lookahead)
                self.assertEqual(loaded, states)
                return {"documents": [{"id": "one"}]}

            prepare.side_effect = preparing
            self.scheduler.task_export_to_dbs()
        monitor.return_value.begin.return_value.finish.assert_called_once_with()

    def test_pending_export_failure_releases_ingestion_priority(self):
        """Existing tasks still acquire and release priority if recovery fails."""
        with mock.patch(
            "app.utils.index_activity.monitor_for"
        ) as monitor, mock.patch.object(
            self.scheduler, "_load_export_job_states", side_effect=RuntimeError("test")
        ):
            with self.assertRaisesRegex(RuntimeError, "test"):
                self.scheduler._resume_persisted_export(mock.Mock(), [42])
        monitor.return_value.begin.assert_called_once_with("ingestion", None)
        monitor.return_value.begin.return_value.finish.assert_called_once_with()

    def test_succeeded_persisted_task_writes_kvrocks_after_status(self):
        """Confirmed Meili success precedes Kvrocks and job completion."""
        meili_index = mock.Mock()
        kvrocks_index = mock.Mock()
        calls = []
        meili_index.get_task.side_effect = lambda *args, **kwargs: (
            calls.append("meili") or SimpleNamespace(status="succeeded", error=None)
        )
        kvrocks_index.add_documents_batch.side_effect = lambda _docs: calls.append(
            "kvrocks"
        )
        job_state = {
            "id": 1,
            "uid": "job-one",
            "exported": False,
            "task_uid": 42,
            "submitted": 1,
            "total": 1,
        }
        source = self.scheduler._split_scan_result_by_port(
            {"addr": "1.1.1.1", "ports": [{"portid": "443", "protocol": "tcp"}]}
        )[0]
        context = self._export_context(meili_index, kvrocks_index)
        context.active_tag_rules.extend(
            self.scheduler.compile_tag_rule_records(
                [SimpleNamespace(query="port:443", tags="product:legacy")]
            )
        )
        with mock.patch.object(
            self.scheduler,
            "_load_job_export_documents",
            side_effect=lambda *args, **kwargs: calls.append("load") or [source],
        ):
            result = self._resume_export_fixture(
                context,
                42,
                [job_state],
            )

        self.assertNotIn("errors", result)
        self.assertEqual(result["documents_exported"], 1)
        self.assertEqual(calls, ["meili", "load", "kvrocks"])
        [indexed] = kvrocks_index.add_documents_batch.call_args.args[0]
        self.assertEqual(indexed["uid"], source["id"])
        self.assertEqual(indexed["port_protocol"], ["tcp/443"])
        self.assertIn("product:legacy", indexed["tag"])
        self.assertTrue(job_state["exported"])
        self.assertIsNone(job_state["task_uid"])
        self.assertEqual(job_state["submitted"], 0)
        meili_index.get_task.assert_called_once_with(42)

    def test_managed_finalization_only_passes_raw_sources_and_live_rules(self):
        """A managed write evaluates live rules without building legacy fields."""
        context = self.scheduler.ExportContext(
            mock.Mock(), mock.Mock(), "/tmp", {}, [], {"revision": "new"}
        )
        sources = [{"id": "one"}, {"id": "two"}]
        state = {"id": 1, "uid": "archive", "submitted": 2, "total": 2}
        with (
            mock.patch.object(
                self.scheduler, "_load_job_export_documents", return_value=sources
            ) as load,
            mock.patch.object(
                self.scheduler, "ingest_indexer_sources", return_value=True
            ) as ingest,
            mock.patch.object(self.scheduler, "_export_index_fields") as extract,
        ):
            self.assertEqual(
                self.scheduler._finalize_ready_export_jobs([state], context), (2, 1)
            )
        load.assert_called_once_with(context, "archive", validate_fields=False)
        ingest.assert_called_once_with(
            context.kvrocks_idx,
            sources,
            live_snapshot=context.live_rule_snapshot,
            desired_revision=None,
            on_batch=self.scheduler.record_ingest_batch,
        )
        extract.assert_not_called()
        context.kvrocks_idx.add_documents_batch.assert_not_called()
        self.assertTrue(state["exported"])

    def test_partial_job_waits_for_all_meili_batches_before_kvrocks(self):
        """One successful chunk cannot expose incomplete job in Kvrocks."""
        meili_index = mock.Mock()
        kvrocks_index = mock.Mock()
        meili_index.get_task.return_value = SimpleNamespace(
            status="succeeded",
            error=None,
        )
        job_state = {
            "id": 1,
            "uid": "large-job",
            "exported": False,
            "task_uid": 46,
            "submitted": 2500,
            "total": 3000,
        }

        result = self._resume_export_fixture(
            self._export_context(meili_index, kvrocks_index),
            46,
            [job_state],
        )

        self.assertNotIn("errors", result)
        self.assertEqual(result["documents_exported"], 0)
        self.assertIsNone(job_state["task_uid"])
        self.assertEqual(job_state["submitted"], 2500)
        self.assertFalse(job_state["exported"])
        kvrocks_index.add_documents_batch.assert_not_called()

    def test_failed_meili_export_never_writes_kvrocks(self):
        """Rejected task resets durable state and leaves Kvrocks untouched."""
        meili_index = mock.Mock()
        kvrocks_index = mock.Mock()
        meili_index.get_task.return_value = SimpleNamespace(
            status="failed",
            error={"message": "bad document"},
        )
        job_state = {
            "id": 1,
            "uid": "job-one",
            "exported": False,
            "task_uid": 43,
            "submitted": 1,
            "total": 1,
        }

        result = self._resume_export_fixture(
            self._export_context(meili_index, kvrocks_index),
            43,
            [job_state],
        )

        self.assertEqual(result["errors"], 1)
        self.assertIsNone(job_state["task_uid"])
        self.assertEqual(job_state["submitted"], 0)
        self.assertIsNone(job_state["total"])
        kvrocks_index.add_documents_batch.assert_not_called()


class MeiliExportStateMigrationTest(TestCase):
    """Validate durable scheduler state migration for existing jobs."""

    @classmethod
    def setUpClass(cls):
        """Load shared fixtures without starting external workers."""
        migration_path = (
            Path(__file__).resolve().parents[1]
            / "webapp"
            / "sql_upd"
            / "21_migrate_from_c1ef29af4ac597787b67d99982f9baade1817222.py"
        )
        spec = importlib.util.spec_from_file_location(
            "meili_export_state_migration",
            migration_path,
        )
        cls.migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.migration)

    def setUp(self):
        """Create isolated state for the regression checks."""
        self.connection = sqlite3.connect(":memory:")
        self.cursor = self.connection.cursor()
        self.cursor.executescript("""
            CREATE TABLE jobs (
                id INTEGER PRIMARY KEY,
                uid VARCHAR(36) NOT NULL,
                exported BOOLEAN NOT NULL DEFAULT 0
            );
            INSERT INTO jobs (id, uid, exported) VALUES (1, 'job-one', 0);
            """)

    def tearDown(self):
        """Provide the tearDown test fixture."""
        self.connection.close()

    def test_migration_adds_idempotent_pending_task_state(self):
        """Existing jobs start with no task and zero submitted documents."""
        self.migration.migrate(self.cursor)
        self.migration.migrate(self.cursor)

        columns = {
            row[1] for row in self.cursor.execute("PRAGMA table_info(jobs)").fetchall()
        }
        state = self.cursor.execute(
            "SELECT meili_task_uid, meili_documents_submitted, "
            "meili_documents_total FROM jobs WHERE id = 1"
        ).fetchone()
        self.assertTrue(
            {
                "meili_task_uid",
                "meili_documents_submitted",
                "meili_documents_total",
            }.issubset(columns)
        )
        self.assertEqual(state, (None, 0, None))
