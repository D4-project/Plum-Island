"""Async Discovery resource bounds, progress and terminal states."""

from contextlib import ExitStack
import json
from threading import BoundedSemaphore
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from app import app
from app.utils import discovery_search as jobs
from app.utils.index_generations import GenerationClient


class DiscoverySearchWorkerTest(TestCase):
    """Control the worker clock independently of the HTTP request lifetime."""

    def setUp(self):
        guards = ExitStack()
        self.addCleanup(guards.close)
        self.now = 100
        self.storage = {}
        self.ttls = {}
        self.raw = Mock()
        self.raw.set.side_effect = self.store
        self.raw.get.side_effect = self.storage.get
        guards.enter_context(patch.object(jobs, "_storage", return_value=self.raw))
        self.waiting = []
        guards.enter_context(
            patch.object(
                jobs, "_enqueue", side_effect=lambda *args: self.waiting.append(args)
            )
        )
        guards.enter_context(patch.object(jobs, "ADMISSION", BoundedSemaphore(5)))
        guards.enter_context(
            patch.object(
                jobs,
                "time",
                SimpleNamespace(monotonic=lambda: self.now, time=lambda: self.now),
            )
        )
        self.slots = BoundedSemaphore(2)

    def store(self, key, value, *, ex, xx=False):
        """Emulate an expiring status record with Redis XX semantics."""
        if xx and key not in self.storage:
            return False
        self.storage[key] = value
        self.ttls[key] = ex
        return True

    def submit(self, execute, max_bytes=2048):
        """Submit work without executing the queued callback."""
        return jobs.submit(app, {"owner": 23}, self.slots, execute, max_bytes=max_bytes)

    def run_next(self):
        """Run the oldest accepted page."""
        run, *args = self.waiting.pop(0)
        run(*args)

    def read(self, job):
        """Read the requesting owner’s saved state."""
        return jobs.poll(app.config, 23, job["search_id"])

    def test_slow_page_runs_once_across_timeouts_and_polls(self):
        """Advance the worker beyond the MCP deadline without replaying the page."""

        def slow_page(checkpoint):
            for _ in range(3):
                self.now += 35
                checkpoint()
                running = self.read(job)
                self.assertEqual(running["status"], "running")
                self.assertGreater(running["index_batches_started"], 0)
            return {"results": {"192.0.2.1": ["test-uid"]}, "next_cursor": None}

        execute = Mock(side_effect=slow_page)
        job = self.submit(execute)
        self.assertEqual(self.read(job)["status"], "queued")
        self.run_next()
        for _ in range(2):
            done = self.read(job)
            self.assertEqual(
                (done["status"], done["index_batches_started"]), ("done", 3)
            )
            self.assertEqual(done["page"]["results"], {"192.0.2.1": ["test-uid"]})
        execute.assert_called_once()
        self.assertEqual(set(self.ttls.values()), {jobs.RESULT_TTL})

    def test_queue_capacity_waiting_deadline_and_recovery(self):
        """Queued work expires without executing and releases its admission."""
        execute = Mock(return_value={})
        admitted = [self.submit(execute) for _ in range(5)]
        self.assertIsNone(self.submit(execute))
        self.now += jobs.DEADLINE_SECONDS + 1
        self.assertEqual(self.read(admitted[0])["status"], "expired")
        for job in admitted:
            self.run_next()
            self.assertEqual(self.read(job)["status"], "expired")
        execute.assert_not_called()
        fresh = self.submit(execute)
        self.run_next()
        self.assertEqual(self.read(fresh)["status"], "done")

    def test_running_deadline_and_failure_preserve_capacity(self):
        """Timeout, backend error and oversized results are distinct terminal states."""

        def late(checkpoint):
            self.now += jobs.DEADLINE_SECONDS + 1
            checkpoint()
            self.fail("Expired search continued")

        for execute, status, code in (
            (late, "expired", "deadline_exceeded"),
            (
                Mock(side_effect=RuntimeError("stored-secret")),
                "failed",
                "backend_unavailable",
            ),
            (Mock(return_value={"large": "x" * 3000}), "failed", "result_too_large"),
        ):
            job = self.submit(execute)
            self.run_next()
            result = self.read(job)
            self.assertEqual((result["status"], result["code"]), (status, code))
            self.assertNotIn("stored-secret", json.dumps(result))
            self.assertNotIn("page", result)
            with self.slots:
                pass

    def test_sparse_key_scan_checks_even_empty_backend_pages(self):
        """A long catalogue walk checks deadlines before every physical SCAN."""
        self.raw.scan.side_effect = [
            (7, []),
            (8, []),
            (0, ["fqdn_requested:example.test"]),
        ]
        checkpoint = Mock(side_effect=[None, jobs.SearchDeadline])
        client = GenerationClient(jobs.SearchBackend(self.raw, checkpoint), "")
        with self.assertRaises(jobs.SearchDeadline):
            list(client.scan_iter(match="fqdn_requested:*"))
        self.assertEqual(self.raw.scan.call_count, 1)
