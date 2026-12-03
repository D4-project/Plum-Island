"""Bounded background execution of one authenticated Discovery search page."""

from dataclasses import dataclass
import json
import logging
from queue import Queue
from threading import BoundedSemaphore, Lock, Thread
import time
from uuid import uuid4

from app.utils.index_generations import (
    CONTROL,
    lease_reader_generation,
    pinned_read,
    restore_reader_generation,
)
from app.utils.kvrocks import KVrocksIndexer

logger = logging.getLogger(__name__)
# Per web process. A worker also takes one of Discovery's existing compute slots.
MAX_JOBS = 5
COMPUTE_SLOTS = 2
PENDING = Queue(maxsize=MAX_JOBS)
WORKER_LOCK = Lock()
WORKERS = []
ADMISSION = BoundedSemaphore(MAX_JOBS)
DEADLINE_SECONDS = 1800
RESULT_TTL = 3600
RETRY_SECONDS = 5


class DiscoveryError(Exception):
    """A redacted, caller-facing Discovery API error."""

    def __init__(self, message, status=400, code=None):
        super().__init__(message)
        self.status = status
        self.code = code


class SearchDeadline(Exception):
    """Queue and execution share a monotonic wall-time budget."""


def _storage(config):
    return KVrocksIndexer(
        config["KVROCKS_HOST"], config["KVROCKS_PORT"], socket_timeout=3
    ).raw


def _key(owner, search_id):
    return f"{CONTROL}discovery:search:{owner}:{search_id}"


def poll(config, owner, search_id):
    """One bounded lookup. Never starts or resumes computation."""
    value = _storage(config).get(_key(owner, search_id))
    if value is None:
        return None
    state = json.loads(value)
    if state["status"] in {"queued", "running"} and time.time() >= state["deadline_at"]:
        return {"search_id": search_id, "status": "expired"}
    return state


def submit(app, state, slots, execute, *, max_bytes):
    """Acknowledge after status storage and queue admission, without waiting for a worker."""
    if not ADMISSION.acquire(blocking=False):  # pylint: disable=consider-using-with
        return None
    try:
        # Keep the incoming cursor's index alive while this page waits in the queue.
        if state.get("generation"):
            restore_reader_generation(app.config, state["generation"])
            lease_reader_generation(
                app.config,
                max(RESULT_TTL, DEADLINE_SECONDS + 30),
                state.get("generation_lease"),
            )
        raw = _storage(app.config)
        deadline = time.monotonic() + DEADLINE_SECONDS
        queued = {
            "search_id": uuid4().hex,
            "status": "queued",
            "deadline_at": time.time() + DEADLINE_SECONDS,
            "retry_after_seconds": RETRY_SECONDS,
            "index_batches_started": 0,
        }
        key = _key(state["owner"], queued["search_id"])
        raw.set(key, json.dumps(queued), ex=DEADLINE_SECONDS + RESULT_TTL)
        # The worker owns a copy; even an immediately completed page has a stable ACK.
        job = PageJob(raw, key, queued.copy(), deadline)
        _enqueue(job.run, app, slots, execute, max_bytes)
    except BaseException:
        ADMISSION.release()
        raise
    return {**queued, "retry_after_seconds": 1}


def _enqueue(*args):
    with WORKER_LOCK:
        WORKERS[:] = [worker for worker in WORKERS if worker.is_alive()]
        if len(WORKERS) < COMPUTE_SLOTS:
            worker = Thread(target=_consume, name="discovery-search", daemon=True)
            worker.start()
            WORKERS.append(worker)
        PENDING.put_nowait(args)


def _consume():
    while True:
        run, *args = PENDING.get()
        try:
            run(*args)
        finally:
            PENDING.task_done()
            del run, args


class SearchBackend:
    """Track a single worker's Kvrocks calls without changing shared index clients."""

    def __init__(self, raw, checkpoint):
        self.raw = raw
        self.checkpoint = checkpoint

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def pipeline(self, *args, **kwargs):
        """Generation reads group commands into bounded pipelines."""
        self.checkpoint()
        return self.raw.pipeline(*args, **kwargs)

    def scan_iter(self, *, match, count):
        """Check deadlines even when a sparse MATCH yields no keys for many batches."""
        cursor = 0
        while True:
            self.checkpoint()
            cursor, keys = self.raw.scan(cursor, match=match, count=count)
            yield from keys
            if not cursor:
                return


@dataclass
class PageJob:
    """One writer for an owner-bound status record in shared storage."""

    raw: object
    key: str
    state: dict
    deadline: float
    last_update: float = 0

    def save(self, ttl):
        """Update an existing record without resurrecting expired work."""
        if not self.raw.set(self.key, json.dumps(self.state), ex=ttl, xx=True):
            raise SearchDeadline

    def check_time(self):
        """Check total time since admission, including queue wait."""
        if time.monotonic() >= self.deadline:
            raise SearchDeadline

    def checkpoint(self):
        """Report progress even when a physical key scan returns empty batches."""
        self.check_time()
        self.state["index_batches_started"] += 1
        now = time.monotonic()
        if now - self.last_update >= RETRY_SECONDS:
            self.save(DEADLINE_SECONDS + RESULT_TTL)
            self.last_update = now

    @pinned_read
    def run(self, app, slots, execute, max_bytes):
        """Own one compute slot during the page and always release admission."""
        acquired = False
        self.last_update = time.monotonic()
        try:
            acquired = slots.acquire(timeout=max(0, self.deadline - time.monotonic()))
            if not acquired:
                raise SearchDeadline
            self.check_time()
            self.state.update(status="running", retry_after_seconds=RETRY_SECONDS)
            self.save(DEADLINE_SECONDS + RESULT_TTL)
            with app.app_context():
                page = execute(self.checkpoint)
                self.check_time()
                self.state.update(status="done", page=page)
                if (
                    len(app.json.response(api_version=1, result=self.state).get_data())
                    > max_bytes
                ):
                    raise DiscoveryError("Response too large; reduce page size", 413)
        except SearchDeadline:
            self.state.update(status="expired", code="deadline_exceeded")
        except DiscoveryError as error:
            self.state.update(
                status="failed",
                code=error.code
                or ("result_too_large" if error.status == 413 else "invalid_search"),
                message=str(error),
            )
        except Exception as error:  # pylint: disable=broad-exception-caught
            logger.error("Discovery search worker failed (%s)", type(error).__name__)
            self.state.update(
                status="failed",
                code="backend_unavailable",
                message="Discovery backend unavailable",
            )
        finally:
            if acquired:
                slots.release()
            if self.state["status"] != "done":
                self.state.pop("page", None)
            self.state.pop("retry_after_seconds", None)
            try:
                self.save(RESULT_TTL)
            except Exception as error:  # pylint: disable=broad-exception-caught
                logger.error(
                    "Could not save Discovery search status (%s)", type(error).__name__
                )
            finally:
                ADMISSION.release()
