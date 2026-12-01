"""Foreground priority, idle acceleration and comparable latency feedback."""

import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import redis

from app.utils.index_activity import (
    ActivityMonitor,
    GUI_SEARCH_RECENT,
    foreground_activity,
    request_signature,
)
from app.utils.index_pacing import LoadController, PacedReconciliationWorker
from app.utils.index_reconciliation import ReconciliationWorker
from app.utils.tag_reconciliation import RulePlan
from test.test_tag_reconciliation import snapshot


class LoadControllerTest(unittest.TestCase):
    """The same state machine must yield for users and accelerate when quiet."""

    def setUp(self):
        self.raw = Mock()
        self.raw.lrange.return_value = []
        self.controller = LoadController(self.raw, {})

    def test_readers_and_ingestion_take_priority_over_idle_boost(self):
        """An active lease always wins even after a long quiet interval."""
        for readers, ingestion in ((1, 0), (0, 1)):
            with self.subTest(readers=readers, ingestion=ingestion):
                self.raw.pipeline.return_value.execute.return_value = [
                    0,
                    readers,
                    0,
                    ingestion,
                    "1",
                ]
                with patch("app.utils.index_pacing.time.time", return_value=100):
                    self.assertFalse(self.controller.ready())
                self.assertEqual(self.controller.mode, "foreground")

    def test_recent_activity_waits_then_idle_work_accelerates(self):
        """Quiet-time protection releases automatically after activity stops."""
        with patch("app.utils.index_pacing.time.time", return_value=100):
            self.raw.pipeline.return_value.execute.return_value = [0, 0, 0, 0, "99"]
            self.assertFalse(self.controller.ready())
            self.assertEqual(self.controller.mode, "quiet")
            self.raw.pipeline.return_value.execute.return_value = [0, 0, 0, 0, "95"]
            self.assertTrue(self.controller.ready())
            self.assertEqual(self.controller.mode, "limited")
            self.raw.pipeline.return_value.execute.return_value = [0, 0, 0, 0, "80"]
            self.assertTrue(self.controller.ready())
            self.assertEqual(self.controller.mode, "idle_boost")

    def test_ten_percent_budget_uses_matching_baselines_only(self):
        """A slow unrelated query cannot be compared with a cheap query baseline."""
        samples = [
            {"id": str(index), "signature": "query-a", "seconds": 1, "baseline": True}
            for index in range(3)
        ]
        samples.append(
            {"id": "other", "signature": "query-b", "seconds": 10, "baseline": False}
        )
        self.raw.lrange.return_value = [json.dumps(item) for item in samples]
        self.controller.observe_latency()
        self.assertIsNone(self.controller.degradation)
        self.assertEqual(self.controller.factor, 1)
        samples.append(
            {"id": "slow", "signature": "query-a", "seconds": 1.2, "baseline": False}
        )
        self.raw.lrange.return_value = [json.dumps(item) for item in samples]
        self.controller.last_metrics = 0
        self.controller.observe_latency()
        self.assertAlmostEqual(self.controller.degradation, 0.2)
        self.assertEqual(self.controller.factor, 2)
        self.controller.last_metrics = 0
        self.controller.observe_latency()
        self.assertEqual(self.controller.comparisons, 1)
        self.assertEqual(self.controller.factor, 2)

    def test_slow_planning_reads_reduce_the_next_unit(self):
        """A large batch does not remain large when the backend is slow."""
        self.controller.planning_observed("meili", 1000, 0.5)
        self.assertEqual(self.controller.planning_sizes["meili"], 100)
        self.controller.planning_observed("meili", 100, 0.001)
        self.assertEqual(self.controller.planning_sizes["meili"], 200)

    def test_latency_feedback_also_limits_idle_boost(self):
        """An idle period cannot bypass slowdown after a measured budget miss."""
        self.controller.factor = 4
        self.controller.mode = "idle_boost"
        worker = PacedReconciliationWorker(self.raw, Mock(), {})
        worker.load = self.controller
        self.assertAlmostEqual(worker.pause_seconds, 0.04)
        self.controller.mode = "limited"
        self.assertAlmostEqual(worker.pause_seconds, 0.4)
        self.controller.planning_observed("meili", 100, 0.05)
        self.assertEqual(self.controller.planning_sizes["meili"], 25)

    def test_slow_fixed_cost_cannot_collapse_inventory_to_single_ids(self):
        """Backend overhead must not multiply a full inventory into tiny reads."""
        self.controller.factor = 16
        for _ in range(8):
            size = self.controller.planning_sizes["meili"]
            self.controller.planning_observed("meili", size, 0.2)
        self.assertEqual(self.controller.planning_sizes["meili"], 25)
        bounded = LoadController(
            self.raw, {"TAG_RECONCILIATION_PLANNING_BATCH_SIZE": 5}
        )
        bounded.planning_observed("meili", 5, 0.2)
        self.assertEqual(bounded.planning_sizes["meili"], 5)

    def test_long_idle_recovers_speed_without_forgetting_foreground_pressure(self):
        """Old slow timings cannot permanently throttle a now-idle server."""
        self.controller.factor = 16
        self.raw.pipeline.return_value.execute.return_value = [0, 0, 0, 0, "100"]
        with patch("app.utils.index_pacing.time.time", return_value=175):
            self.assertTrue(self.controller.ready())
        self.assertEqual(self.controller.effective_factor, 8)
        with patch("app.utils.index_pacing.time.time", return_value=355):
            self.assertTrue(self.controller.ready())
        self.assertEqual(self.controller.effective_factor, 1)
        self.raw.pipeline.return_value.execute.return_value = [0, 1, 0, 0, "355"]
        with patch("app.utils.index_pacing.time.time", return_value=355):
            self.assertFalse(self.controller.ready())
        self.assertEqual(self.controller.effective_factor, 16)

    def test_stop_interrupts_foreground_wait(self):
        """No polling or background work after the stop flag is raised."""
        self.assertFalse(self.controller.wait(lambda: True))
        self.raw.pipeline.assert_not_called()


class IndexingModeTest(unittest.TestCase):
    """Report which backends the current reconciliation uses."""

    def test_new_http_rule_reuses_unchanged_nse_rule_results(self):
        """An existing NSE text rule does not make an unrelated update full."""
        nse = ("rdp", 'nse.body:rdp.lk:"target_name: example"', ["proto:rdp"])
        http = ("http", "http_server:nginx", ["product:nginx"])
        current = snapshot([nse, http])
        for previous, expected in ((snapshot([nse]), False), (snapshot([http]), True)):
            with self.subTest(uses_meilisearch=expected):
                worker = PacedReconciliationWorker(Mock(), Mock(), {})
                worker.job = {"full": False, "snapshot": current, "previous": previous}
                worker.plan = RulePlan(current, previous)
                with patch.object(ReconciliationWorker, "start", return_value=True):
                    self.assertTrue(worker.start())
                worker.load.publish(force=True)
                pacing = json.loads(worker.raw.set.call_args.args[1])
                self.assertIs(pacing["uses_meilisearch"], expected)

    def test_unplanned_meilisearch_reads_survive_a_later_kvrocks_batch(self):
        """A mixed job retains its source mode through a checkpoint and resume."""
        state = snapshot([])
        worker = PacedReconciliationWorker(Mock(), Mock(), {})
        worker.job = {"full": False, "snapshot": state, "previous": state}
        worker.plan = RulePlan(state, state)
        with patch.object(worker.load, "wait", return_value=True):
            for phase in ("reparsing", "retagging"):
                worker.job["phase"] = phase
                with patch.object(ReconciliationWorker, "process_uid"):
                    worker.process_uid("capture")
        self.assertTrue(worker.job["uses_meilisearch"])
        self.assertTrue(worker.load.uses_meilisearch)

        resumed = PacedReconciliationWorker(Mock(), Mock(), {})
        resumed.job = dict(worker.job, phase="scanning")
        resumed.plan = worker.plan
        with patch.object(ReconciliationWorker, "start", return_value=True):
            self.assertTrue(resumed.start())
        self.assertTrue(resumed.load.uses_meilisearch)


class ReconciliationEtaTest(unittest.TestCase):
    """Measure only work completed while a timer was running."""

    def test_resume_keeps_measured_time_and_excludes_worker_downtime(self):
        raw = Mock()
        worker = PacedReconciliationWorker(raw, Mock(), {})
        worker.job = {"processed": 60, "total": 100}
        with patch.object(worker.load, "wait", return_value=True), patch.object(
            ReconciliationWorker, "scan_batch"
        ), patch("app.utils.index_pacing.time.monotonic", side_effect=[100, 110]):
            worker.scan_batch()
            worker.checkpoint(processed=70)
        self.assertEqual(worker.job["scan_elapsed_seconds"], 10)
        self.assertEqual(worker.load.eta_seconds, 30)

        resumed = PacedReconciliationWorker(raw, Mock(), {})
        resumed.job = json.loads(raw.set.call_args.args[1])
        with patch.object(resumed.load, "wait", return_value=True), patch.object(
            ReconciliationWorker, "scan_batch"
        ), patch("app.utils.index_pacing.time.monotonic", side_effect=[500, 520]):
            resumed.scan_batch()
            resumed.checkpoint(processed=80)
        self.assertEqual(resumed.job["scan_elapsed_seconds"], 30)
        self.assertEqual(resumed.load.eta_seconds, 30)


class ActivityMonitorTest(unittest.TestCase):
    """Optional activity telemetry cannot change request results or leak queries."""

    def test_backend_failure_does_not_break_foreground_request(self):
        """Prioritization is best effort when the backend is unreachable."""
        raw = Mock()
        raw.pipeline.return_value.execute.side_effect = redis.ConnectionError()
        self.assertIsNone(ActivityMonitor(raw).begin())

    def test_gui_completion_renews_cooldown_after_initial_timeout(self):
        from app import app

        raw = Mock()
        pipe = raw.pipeline.return_value
        pipe.execute.side_effect = [redis.TimeoutError(), []]
        with app.test_request_context("/kvsearchview/query"), patch(
            "app.utils.index_activity.threading.Thread"
        ):
            lease = ActivityMonitor(raw).begin(signature="sample")
            self.assertTrue(lease.gui_search)
            self.assertIsNone(lease.signature)
            pipe.reset_mock()
            lease.finish()
        pipe.set.assert_any_call(GUI_SEARCH_RECENT, "1", ex=60)

    def test_signature_is_specific_anonymous_and_skips_continuations(self):
        """Different queries/windows cannot silently share timing baselines."""
        request = SimpleNamespace(
            endpoint="KVSearchView.query", is_json=False, args={"q": "port:443"}
        )
        first = request_signature(request)
        self.assertEqual(len(first), 128)
        self.assertNotIn("port", first)
        request.args["q"] = "port:22"
        self.assertNotEqual(first, request_signature(request))
        request.args["search_id"] = "continuation"
        self.assertIsNone(request_signature(request))

    def test_api_signature_uses_json_query(self):
        """API and GUI use different input names; both distinguish queries."""
        payload = {"query": "port:443", "from_ts": 10, "to_ts": 20}
        request = SimpleNamespace(
            endpoint="DiscoveryApi.search",
            is_json=True,
            get_json=lambda **_kwargs: payload,
        )
        first = request_signature(request)
        payload["query"] = "port:22"
        self.assertNotEqual(first, request_signature(request))
        payload["cursor"] = "next-page"
        self.assertIsNone(request_signature(request))

    def test_invalid_json_does_not_fail_inside_telemetry(self):
        """Endpoint validation retains ownership of invalid request payloads."""
        request = SimpleNamespace(
            endpoint="KVSearchView.query", is_json=True, get_json=lambda **_kwargs: [1]
        )
        self.assertIsNone(request_signature(request))

    def test_failed_work_does_not_record_a_successful_latency(self):
        """Backend errors must not establish an artificially cheap baseline."""
        monitor = Mock()
        lease = monitor.begin.return_value
        lease.signature = "query"
        with patch("app.utils.index_activity.monitor_for", return_value=monitor):
            with self.assertRaises(ValueError):
                with foreground_activity({}, signature="query"):
                    raise ValueError("search failed")
        self.assertIsNone(lease.signature)
        lease.finish.assert_called_once()

    def test_nested_report_searches_share_one_foreground_lease(self):
        """Nested read helpers must not add one heartbeat per backend call."""
        monitor = Mock()
        with patch("app.utils.index_activity.monitor_for", return_value=monitor):
            with foreground_activity({}) as outer:
                with foreground_activity({}) as inner:
                    self.assertIs(outer, inner)
        monitor.begin.assert_called_once()
        outer.finish.assert_called_once()


if __name__ == "__main__":
    unittest.main()
