"""Bounded, administrator-only operational diagnostics; never return secrets."""

from datetime import datetime, timezone
import os
import re
import threading
import time
from urllib.parse import urlsplit

from flask import current_app, g, jsonify, request
from flask_appbuilder.api import BaseApi, expose, protect
from meilisearch import Client

from . import db
from .models import IngestionStatSample, Jobs
from .logging_config import configured_log_directory
from .logs_view import _list_logs, _open_descriptor, _read_log_page
from .utils.kvrocks import KVrocksIndexer
from .utils.index_reconciliation import reconciliation_status
from .utils.index_activity import pacing_status
from .utils.export_telemetry import read_progress

SLOT = threading.BoundedSemaphore(1)


def fields(value, names):
    """Explicit allowlist: no backend messages, document content or credentials."""
    if hasattr(value, "model_dump"):
        value = value.model_dump(by_alias=True)
    elif not isinstance(value, dict):
        value = vars(value)
    return {
        name: (
            value[name].isoformat()
            if isinstance(value[name], datetime)
            else value[name]
        )
        for name in names
        if name in value
    }


def task_summary(task):
    result = fields(
        task,
        (
            "uid",
            "indexUid",
            "status",
            "type",
            "duration",
            "enqueuedAt",
            "startedAt",
            "finishedAt",
        ),
    )
    source = (
        task.model_dump(by_alias=True, mode="json")
        if hasattr(task, "model_dump")
        else task
    )
    result["details"] = fields(
        source.get("details") or {},
        (
            "receivedDocuments",
            "indexedDocuments",
            "deletedDocuments",
            "providedIds",
            "matchedTasks",
            "canceledTasks",
            "deletedTasks",
        ),
    )
    result["error"] = fields(source.get("error") or {}, ("code", "type"))
    return result


def ingestion():
    """Read cached samples and bounded job rows, not COUNT(*) or the inbox."""
    try:
        sample = (
            db.session.query(IngestionStatSample)
            .order_by(IngestionStatSample.sampled_at.desc())
            .first()
        )
        rows = (
            db.session.query(
                Jobs.id,
                Jobs.meili_task_uid,
                Jobs.meili_documents_submitted,
                Jobs.meili_documents_total,
                Jobs.job_end,
            )
            .filter(
                Jobs.active.is_(False),
                Jobs.exported.is_(False),
                Jobs.finished.is_(True),
            )
            .limit(10)
            .all()
        )
        return {
            "sample": (
                None
                if sample is None
                else {
                    "sampled_at": sample.sampled_at.isoformat() + "Z",
                    "pending_reports": sample.pending_reports,
                    "pending_documents": sample.pending_documents,
                    "unknown_reports": sample.unknown_reports,
                }
            ),
            "pending_job_sample": [dict(row._mapping) for row in rows],
            "sample_limit": 10,
            "database": db.engine.dialect.name,
        }
    finally:
        # Do not keep a read transaction open during network probes.
        db.session.remove()


def indexing():
    indexer = KVrocksIndexer(
        current_app.config["KVROCKS_HOST"],
        current_app.config["KVROCKS_PORT"],
        socket_timeout=2,
    )
    try:
        status = reconciliation_status(indexer.raw)
        status.pop("message", None)
        status["pacing"] = fields(
            pacing_status(indexer.raw),
            (
                "mode",
                "heartbeat",
                "foreground_operations",
                "eta_seconds",
                "uses_meilisearch",
                "slowdown_factor",
                "missing_sources",
                "observed_degradation",
                "excluded_sources",
            ),
        )
        return status
    finally:
        indexer.raw.connection_pool.disconnect()


def log_activity():
    """Extract facts only from the latest 256 KiB; never serve raw log lines."""
    with _open_descriptor(
        configured_log_directory(current_app.config), os.O_DIRECTORY
    ) as directory:
        logs = _list_logs(directory)
        if not logs:
            return {"events": [], "no_logs": True}
        page = _read_log_page(directory, logs[0], None, None)
    events = []
    locks = 0
    for line in page.text.splitlines():
        locks += int("database is locked" in line)
        stamp = re.match(r"^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)", line)
        if not stamp:
            continue
        event = None
        match = re.search(r"Scheduler TASK: (starting|finished) (\w+)", line)
        if match:
            event = {"kind": "scheduler_step", "state": match[1], "step": match[2]}
        match = re.search(
            r"Meilisearch export task (\d+) (submitted|remains processing|remains enqueued)",
            line,
        )
        if match:
            event = {"kind": "meili_export", "uid": int(match[1]), "state": match[2]}
        if "maximum number of running instances reached" in line:
            event = {"kind": "scheduler_overlap_skipped"}
        if "was missed by" in line:
            event = {"kind": "scheduler_misfire"}
        if event:
            events.append(dict(event, logged_at=stamp[1]))
    return {
        "events": events[-50:],
        "sqlite_lock_mentions": locks,
        "bytes_read": page.end - page.start,
        "file_size": page.size,
        "scope": "latest log tail only; timestamps use server log timezone",
    }


class DiagnosticsApi(BaseApi):
    """JWT credentials and active Admin role required, even with mistaken grants."""

    route_base = "/api/v1/diagnostics"
    allow_browser_login = False

    @expose("/snapshot", methods=["GET"])
    @protect()
    def snapshot(self):
        user = getattr(g, "user", None)
        if not (
            user
            and getattr(user, "is_active", False)
            and any(
                role.name == self.appbuilder.sm.auth_role_admin for role in user.roles
            )
        ):
            return jsonify(message="Administrator credentials required"), 403
        uid = request.args.get("task_uid")
        if set(request.args) - {"task_uid"} or (
            uid is not None and not re.fullmatch(r"[0-9]{1,18}", uid)
        ):
            return jsonify(message="Expected optional numeric task_uid"), 400
        if not SLOT.acquire(blocking=False):
            return jsonify(message="Diagnostics busy; retry later"), 503
        try:
            result = {
                "schema_version": 1,
                "observed_at": datetime.now(timezone.utc).isoformat(),
            }

            def probe(name, function):
                started = time.monotonic()
                try:
                    result[name] = {"ok": True, "data": function()}
                except Exception as error:  # each dependency can fail independently
                    result[name] = {"ok": False, "error_type": type(error).__name__}
                    code = getattr(error, "code", None)
                    if isinstance(code, str) and re.fullmatch(r"[a-z_]{1,80}", code):
                        result[name]["error_code"] = code
                result[name]["elapsed_ms"] = round(
                    (time.monotonic() - started) * 1000, 1
                )

            probe("ingestion", ingestion)
            probe("export_progress", read_progress)
            config = current_app.config
            endpoint = urlsplit(config["MEILI_DATABASE_URI"])
            result["meili_endpoint"] = {
                "scheme": endpoint.scheme,
                "host": endpoint.hostname,
                "port": endpoint.port,
            }
            client = Client(
                config["MEILI_DATABASE_URI"], config.get("MEILI_KEY"), timeout=3
            )
            probe("meili_health", lambda: fields(client.health(), ("status",)))
            probe(
                "meili_version",
                lambda: fields(
                    client.get_version(), ("pkgVersion", "commitSha", "commitDate")
                ),
            )
            probe(
                "meili_index",
                lambda: fields(
                    client.index("plum").get_stats(),
                    ("numberOfDocuments", "isIndexing"),
                ),
            )
            probe(
                "meili_tasks",
                lambda: [
                    task_summary(t)
                    for t in client.get_tasks(
                        {"indexUids": ["plum"], "limit": 10}
                    ).results
                ],
            )
            if uid is not None:
                probe("meili_task", lambda: task_summary(client.get_task(int(uid))))
            probe("indexing", indexing)
            probe("activity", log_activity)
            response = jsonify(result)
            response.headers["Cache-Control"] = "no-store"
            return response
        finally:
            SLOT.release()
