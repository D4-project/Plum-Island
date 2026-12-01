"""Best-effort export timing, independent of SQL and Kvrocks availability."""

from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import json
import logging
import os
import tempfile
import time

from flask import current_app, has_app_context
from app import app
from app.logging_config import configured_log_directory

CURRENT = ContextVar("export_telemetry", default=None)
logger = logging.getLogger(__name__)
FILENAME = ".export-progress.json"


def publish(state):
    """Atomic tiny snapshot; telemetry failure must never interrupt ingestion."""
    temporary = None
    try:
        directory = configured_log_directory(
            current_app.config if has_app_context() else app.config
        )
        directory.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as out:
            temporary = out.name
            json.dump(state, out)
        os.replace(temporary, directory / FILENAME)
    except OSError:
        pass
    finally:
        if temporary and os.path.exists(temporary):
            try:
                os.unlink(temporary)
            except OSError:
                pass


def read_progress():
    path = configured_log_directory(current_app.config) / FILENAME
    try:
        with path.open() as source:
            state = json.loads(source.read(65536))
    except FileNotFoundError:
        return {"available": False}
    now = time.time()
    state["snapshot_age_seconds"] = max(0, now - state["updated_at"])
    state["stage_age_seconds"] = (
        max(0, now - state["stage_started_at"]) if state["active"] else 0
    )
    state["scope"] = "local scheduler snapshot; active does not prove process is alive"
    return state


@contextmanager
def stage(name, **identifiers):
    state = CURRENT.get()
    if state is None:
        yield
        return
    previous = state["stage"]
    started = time.monotonic()
    state.update(stage=name, stage_started_at=time.time(), updated_at=time.time())
    state.update(
        {key: int(value) for key, value in identifiers.items() if value is not None}
    )
    publish(state)
    try:
        yield
    except Exception:
        state["failed_stage"] = name
        raise
    finally:
        elapsed = time.monotonic() - started
        item = state["timings"].setdefault(name, {"seconds": 0, "calls": 0})
        item["seconds"] = round(item["seconds"] + elapsed, 6)
        item["calls"] += 1
        state.update(
            stage=previous, stage_started_at=time.time(), updated_at=time.time()
        )
        publish(state)


def measured(name):
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            with stage(name):
                return function(*args, **kwargs)

        return wrapped

    return decorate


def progress(**counts):
    state = CURRENT.get()
    if state is not None:
        state.update(
            {key: int(value) for key, value in counts.items() if value is not None}
        )


def record_ingest_batch(count, interactive):
    """Expose confirmed writes through the existing scheduler snapshot."""
    state = CURRENT.get()
    if state is None:
        return
    mode = "interactive" if interactive else "bulk"
    changed = state.get("kvrocks_write_mode") != mode
    state["kvrocks_write_mode"] = mode
    state["kvrocks_last_batch_size"] = count
    counter = f"kvrocks_{mode}_documents"
    state[counter] = state.get(counter, 0) + count
    now = time.time()
    if changed or now - state["updated_at"] >= 5:
        state["updated_at"] = now
        publish(state)


def measured_export(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        started = time.monotonic()
        state = {
            "active": True,
            "pid": os.getpid(),
            "started_at": time.time(),
            "updated_at": time.time(),
            "stage_started_at": time.time(),
            "stage": "starting",
            "timings": {},
            "jobs_completed": 0,
            "documents_completed": 0,
        }
        token = CURRENT.set(state)
        publish(state)
        try:
            result = function(*args, **kwargs)
            state["outcome"] = "error" if result.get("errors") else "completed_tick"
            return result
        except Exception as error:
            state.update(outcome="error", error_type=type(error).__name__)
            raise
        finally:
            state.update(
                active=False,
                updated_at=time.time(),
                elapsed_seconds=round(time.monotonic() - started, 6),
            )
            publish(state)
            # Only internally generated stage names and numeric counters.
            logger.info(
                "Export timing: %s",
                json.dumps(
                    {
                        "seconds": state["elapsed_seconds"],
                        "timings": state["timings"],
                        "jobs_completed": state["jobs_completed"],
                        "documents_completed": state["documents_completed"],
                        "kvrocks_bulk_documents": state.get("kvrocks_bulk_documents", 0),
                        "kvrocks_interactive_documents": state.get(
                            "kvrocks_interactive_documents", 0
                        ),
                    },
                    sort_keys=True,
                ),
            )
            CURRENT.reset(token)

    return wrapped
