"""Scheduler-owned subprocess lifecycle; no heavy indexing in scheduler threads."""

import os
from pathlib import Path
import subprocess
import sys
import time
import logging

from plum_settings import child_settings_environment, publish_controller_settings

from app.utils.index_generations import CONTROL, file_lock, read_json
from app.utils.index_reconciliation import (
    has_rule_drift,
    processing_revision,
    queue_snapshot,
    resumable_parser_block,
    state_directory,
)
from app.utils.index_source_recovery import MISSING_SOURCES, requeue_orphan_exclusion
from app.utils.index_retry import retry_delay, transient_error
from app.utils.scan_port_backfill import BACKFILL_DONE
from app.utils.tag_runtime import queue_committed_snapshot

logger = logging.getLogger(__name__)


class IndexSupervisor:
    """Own only processes we launched; never signal a PID read from storage."""

    def __init__(self, raw, config):
        publish_controller_settings(config)
        self.raw = raw
        self.config = config
        self.process = None
        self.stopped = False
        self.retry_at = 0.0
        self.retry_attempts = 0

    def stop(self):
        """Ask our child to finish its current unit and save a checkpoint."""
        self.stopped = True
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()

    def tick(self, snapshot=None):
        """Defer backend outages to later ticks without sleeping in the scheduler."""
        if self.stopped:
            return
        if time.monotonic() < self.retry_at:
            if self.process is not None and not self.config.get(
                "TAG_RECONCILIATION_ENABLED", True
            ):
                if self.process.poll() is None:
                    self.process.terminate()
            return
        try:
            self._tick(snapshot)
        except Exception as error:
            if not transient_error(error):
                raise
            self.retry_attempts += 1
            delay = retry_delay(self.retry_attempts)
            self.retry_at = time.monotonic() + delay
            logger.warning(
                "Index supervisor backend unavailable (%s); retrying in %.0fs",
                type(error).__name__,
                delay,
                exc_info=self.retry_attempts == 1
                and logger.isEnabledFor(logging.DEBUG),
            )
        else:
            if self.retry_attempts:
                logger.info("Index supervisor backend connection recovered")
            self.retry_at = 0.0
            self.retry_attempts = 0

    def _tick(self, snapshot):
        """Reconcile committed desired state, reap a child and start pending work."""
        if snapshot is None:
            snapshot = queue_committed_snapshot(self.raw)
        else:
            queue_snapshot(self.raw, snapshot)
        if self.process is not None:
            if self.process.poll() is None:
                if not self.config.get("TAG_RECONCILIATION_ENABLED", True):
                    self.process.terminate()
                return
            self.process = None
        if self.stopped or not self.config.get("TAG_RECONCILIATION_ENABLED", True):
            return
        job = read_json(self.raw, "job", {})
        failure = read_json(self.raw, "failure", {})
        published = read_json(self.raw, "published", {})
        force_full = bool(self.raw.get(CONTROL + "force_full"))
        pending = snapshot.get("revision") != published.get("revision")
        pending = pending or force_full
        backfill_pending = bool(published) and self.raw.get(BACKFILL_DONE) != "1"
        resume_parser = resumable_parser_block(self.raw, job, snapshot)
        if (
            not resume_parser
            and job.get("phase") == "blocked"
            and snapshot.get("revision") == processing_revision(job)
            and not force_full
        ):
            job = requeue_orphan_exclusion(self.raw, job)
            if job.get("phase") == "blocked" and not backfill_pending:
                return
        if (
            not pending
            and not backfill_pending
            and job.get("phase", "done") == "done"
            and not has_rule_drift(self.raw)
            and not self.raw.zcount(MISSING_SOURCES, "-inf", time.time())
        ):
            return
        if (
            not force_full
            and not backfill_pending
            and max(
                0 if resume_parser else float(job.get("retry_at") or 0),
                float(failure.get("retry_at") or 0),
            )
            > time.time()
        ):
            return
        try:
            with file_lock(state_directory() / "worker.lock", blocking=False):
                pass
        except BlockingIOError:
            return
        root = Path(__file__).resolve().parents[3]
        environment = dict(os.environ)
        environment.pop("WERKZEUG_RUN_MAIN", None)
        environment.update(child_settings_environment(self.config))
        environment["PLUM_INDEX_PARENT_PID"] = str(os.getpid())
        self.process = subprocess.Popen(  # pylint: disable=consider-using-with
            [sys.executable, str(root / "tools" / "reconcile_index.py")],
            cwd=str(root / "webapp"),
            env=environment,
        )
