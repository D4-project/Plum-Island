"""Durable background reconciliation and the common ingestion write barrier."""

import json
import logging
import os
import time
from collections import Counter, OrderedDict
from contextlib import contextmanager, ExitStack
from pathlib import Path
from threading import Lock
from uuid import uuid4

try:
    from .domains import parse_hostname
    from . import requested_history
    from .kvrocks import KVrocksIndexer
    from .mutils import normalized_field_values
    from .ptr_index import merge_ptr_history, ptr_history_key
    from .search_query import iter_criteria
    from .scan_ports import build_scan_port, queue_scan_port, read_scan_ports
    from .index_generations import (
        ACTIVE,
        CONTROL,
        GUI_SEARCH_RECENT,
        GenerationClient,
        file_lock,
        generation_prefix,
        read_json,
        write_json,
    )
    from .index_revision_compat import same_parser_code
    from .tag_reconciliation import RulePlan, code_revision, fingerprint
    from .result_parser import parse_json, prepare_kvrocks_document
except ImportError:
    from domains import parse_hostname
    import requested_history
    from kvrocks import KVrocksIndexer
    from mutils import normalized_field_values
    from ptr_index import merge_ptr_history, ptr_history_key
    from search_query import iter_criteria
    from scan_ports import build_scan_port, queue_scan_port, read_scan_ports
    from index_generations import (
        ACTIVE,
        CONTROL,
        GUI_SEARCH_RECENT,
        GenerationClient,
        file_lock,
        generation_prefix,
        read_json,
        write_json,
    )
    from index_revision_compat import same_parser_code
    from tag_reconciliation import RulePlan, code_revision, fingerprint
    from result_parser import parse_json, prepare_kvrocks_document

FIELDS = (
    "net",
    "fqdn",
    "fqdn_requested",
    "domain_requested",
    "host",
    "domain",
    "tld",
    "tag",
    "port",
    "port_protocol",
    "nodata",
    "http_title",
    "http_favicon_path",
    "http_favicon_mmhash",
    "http_favicon_md5",
    "http_favicon_sha256",
    "http_cookiename",
    "http_etag",
    "http_header",
    "http_headval",
    "http_server",
    "x509_issuer",
    "x509_issuer_cn",
    "x509_md5",
    "x509_sha1",
    "x509_sha256",
    "x509_subject",
    "x509_subject_cn",
    "x509_san",
    "banner",
    "service",
    "engine",
)
CAPTURE_FIELDS = tuple(field for field in FIELDS if field not in {"tag", "engine"})

logger = logging.getLogger(__name__)
DESIRED = CONTROL + "desired"
DESIRED_REVISION = CONTROL + "desired_revision"
RETAG_POLL_SECONDS = 0.25
INGEST_IDLE_BATCH_SIZE = 32
INGEST_BATCH_BYTES = 256 * 1024


class SnapshotInvalid(ValueError):
    """Frozen inputs cannot execute; a corrected revision needs a fresh run."""


def state_directory():
    """All writers to one backend must share this controller-local directory."""
    default = Path(__file__).resolve().parents[1] / "index_state"
    return Path(os.environ.get("PLUM_INDEX_STATE_DIR", str(default)))


@contextmanager
def write_barrier(background=False):
    """Give waiting foreground writers priority between background units."""
    directory = state_directory()
    if not background:
        with file_lock(directory / "ingestion.lock", shared=True):
            with file_lock(directory / "writes.lock"):
                yield
        return
    while True:
        with ExitStack() as locks:
            try:
                locks.enter_context(
                    file_lock(directory / "ingestion.lock", blocking=False)
                )
                locks.enter_context(
                    file_lock(directory / "writes.lock", blocking=False)
                )
            except BlockingIOError:
                pass
            else:
                yield
                return
        time.sleep(0.01)


def index_for(client):
    """Use the existing field/index implementation with an explicit keyspace."""
    indexer = KVrocksIndexer.__new__(KVrocksIndexer)
    indexer.r = client
    return indexer


def load_document(client, uid, *, preserve_storage=False):
    """Reconstruct normalized fields and accumulated timestamps in one batch."""
    return _load_documents(client, [uid], preserve_storage=preserve_storage)[0]


def _load_documents(client, uids, *, preserve_storage=False, fields=FIELDS):
    """Fetch before-images together, in journal order."""
    pipe = client.pipeline(transaction=False)
    for uid in uids:
        pipe.hgetall(f"doc:{uid}")
        for field in fields:
            pipe.smembers(f"{field}s:{uid}")
        pipe.get(f"contributions:{uid}")
        pipe.hgetall(f"ptr_seen:{uid}")
        pipe.get(f"requested_history:{uid}")
    values = iter(pipe.execute())
    documents = []
    for uid in uids:
        document = dict(next(values), uid=uid, id=uid)
        document.update((field, sorted(next(values))) for field in fields)
        if not preserve_storage:
            document.pop("nse_marker", None)
            if "engine" in document and not document["engine"]:
                document["engine"] = ["nmap"]
        document["_contributions"] = json.loads(next(values) or "{}")
        history = next(values) or {}
        if history:
            document["_ptr_seen"] = merge_ptr_history(history)
        groups = next(values)
        if groups:
            document["_requested_history"] = json.loads(groups)
        documents.append(document)
    return documents


def coverage_profile(snapshot):
    """Share one immutable profile among all captures processed with it."""
    return {"code": snapshot["code"], "parser": snapshot["parser"]}


def parsed_source(source, snapshot):
    """Parse without tags; the contribution engine owns rule dependency order."""
    parsed = parse_json(source, snapshot["parser"], tag_rules=[])
    if parsed is None:
        raise ValueError("Source capture is not indexable under the frozen parser")
    return prepare_kvrocks_document(source, parsed, tag_rules=[])


def merge_history(document, before, parser=None, *, staged_groups=None):
    """Merge source dates with accumulated Kvrocks history, never overwrite it."""
    observed = KVrocksIndexer.requested_groups(document)
    document["_requested_history"] = requested_history.merge(
        requested_history.observation(before, (None, None)) if before.get("ip") else {},
        staged_groups or {},
        observed,
    )
    if parser is not None:
        document["_requested_history"] = requested_history.reparse_domains(
            document["_requested_history"],
            lambda name: parse_hostname(name, parser.get("TLDADD", ())),
        )
        document["_replace_requested_history"] = True
    first, last = KVrocksIndexer.merged_seen_range(document, before)
    if first is not None:
        document.update(first_seen=first, last_seen=last)
    if history := before.get("_ptr_seen"):
        document["_ptr_seen"] = history


def unchanged_capture_fields(before, document):
    """Compare the structural values the full Kvrocks writer would store."""
    if (
        before.get("ip") != document["ip"]
        or before.get("_requested_history") != document.get("_requested_history")
        or "nse_marker" in before
        or before.get("_ptr_seen", {}) != KVrocksIndexer.document_ptr_history(document)
    ):
        return False
    first_seen, last_seen = KVrocksIndexer.merged_seen_range(before, document)
    if first_seen is not None and (
        before.get("first_seen") != str(first_seen)
        or before.get("last_seen") != str(last_seen)
    ):
        return False
    engines = document.get("engine") or []
    if isinstance(engines, str):
        engines = [engines]
    stored_engine = (
        ["masscan"]
        if any(str(value).strip().lower() == "masscan" for value in engines)
        else []
    )
    fields = (
        dict(
            document,
            **requested_history.members(document.get("_requested_history", {})),
        )
        if document.get("_requested_history")
        else document
    )
    return before["engine"] == stored_engine and all(
        set(before[field]) == set(normalized_field_values(fields.get(field, [])))
        for field in CAPTURE_FIELDS
    )


def _store_coverage_profile(raw, snapshot, rule_drift):
    profile = coverage_profile(snapshot)
    if rule_drift:
        profile["rule_revision"] = snapshot["revision"]
    profile_id = fingerprint(profile)
    raw.set(
        CONTROL + "coverage:" + profile_id,
        json.dumps(profile, sort_keys=True),
        nx=True,
    )
    return profile_id


def _queue_coverage_link(pipe, uid, profile_id, rule_drift):
    pipe.set(f"coverage:{uid}", profile_id)
    if rule_drift is not None:
        update_drift = pipe.sadd if rule_drift else pipe.srem
        update_drift("rule_drift", uid)


def queue_capture_coverage(raw, pipe, uid, snapshot, rule_drift):
    """Store the shared coverage profile before linking the capture to it."""
    profile_id = _store_coverage_profile(raw, snapshot, rule_drift)
    _queue_coverage_link(pipe, uid, profile_id, rule_drift)


def save_reparse_delta(client, document, contributions, snapshot, before, rule_drift):
    """Inherit the capture fields and apply tag and rule membership differences."""
    uid = document["uid"]
    old_tags = set(before["tag"])
    tags = {tag.lower() for tag in document["tag"] if tag}
    old_contributions = before["_contributions"]
    pipe = client.pipeline()
    for tag in sorted(old_tags - tags):
        pipe.srem(f"tags:{uid}", tag)
        pipe.srem(f"tag:{tag}", uid)
    for tag in sorted(tags - old_tags):
        pipe.sadd(f"tags:{uid}", tag)
        pipe.sadd(f"tag:{tag}", uid)
    for rule_id in sorted(old_contributions.keys() - contributions.keys()):
        pipe.srem(f"rule_matches:{rule_id}", uid)
    for rule_id in sorted(contributions.keys() - old_contributions.keys()):
        pipe.sadd(f"rule_matches:{rule_id}", uid)
    if old_contributions != contributions:
        pipe.set(f"contributions:{uid}", json.dumps(contributions, sort_keys=True))
    if tags:
        pipe.sadd(KVrocksIndexer.TAG_CATALOGUE_KEY, *sorted(tags))
    if "scan_port" in document:
        queue_scan_port(pipe, uid, document["scan_port"])
    queue_capture_coverage(client.raw, pipe, uid, snapshot, rule_drift)
    pipe.execute()


def save_document(
    client, document, contributions, snapshot, *, old=None, full=True, rule_drift=None
):  # pylint: disable=too-many-arguments
    """Apply idempotently, including memberships lost from a mutable COW parent."""
    uid = document["uid"]
    indexer = index_for(client)
    if old:
        pipe = client.pipeline()
        for field in FIELDS if full else ("tag",):
            for value in old.get(field, []):
                pipe.srem(f"{field}:{value}", uid)
        for rule_id in old.get("_contributions", {}):
            pipe.srem(f"rule_matches:{rule_id}", uid)
        pipe.execute()
    if full:
        indexer.add_documents_batch([document])
    else:
        indexer.replace_field_values_batch("tag", [document])
    previous = json.loads(client.get(f"contributions:{uid}") or "{}")
    profile_id = (
        _store_coverage_profile(client.raw, snapshot, rule_drift)
        if full or rule_drift is not None
        else None
    )
    pipe = client.pipeline()
    _queue_document_metadata(
        pipe, document, contributions, previous, profile_id, rule_drift
    )
    pipe.execute()


def _queue_document_metadata(
    pipe, document, contributions, previous, profile_id, rule_drift
):
    """Keep tag contributions, coverage and port evidence in the same commit."""
    uid = document["uid"]
    for rule_id in previous:
        pipe.srem(f"rule_matches:{rule_id}", uid)
    for rule_id in contributions:
        pipe.sadd(f"rule_matches:{rule_id}", uid)
    if profile_id is not None:
        _queue_coverage_link(pipe, uid, profile_id, rule_drift)
    if "scan_port" in document:
        queue_scan_port(pipe, uid, document["scan_port"])
    pipe.set(f"contributions:{uid}", json.dumps(contributions, sort_keys=True))


def _source_groups(sources):
    """Bound preparation in memory. A repeated UID must see its previous write."""
    group, uids, size = [], set(), 0
    for source in sources:
        uid = source["id"]
        length = len(json.dumps(source, ensure_ascii=True))
        if group and (
            len(group) >= INGEST_IDLE_BATCH_SIZE
            or uid in uids
            or size + length > INGEST_BATCH_BYTES
        ):
            yield group
            group, uids, size = [], set(), 0
        group.append(source)
        uids.add(uid)
        size += length
    if group:
        yield group


class IngestionPlans:
    """Keep live and published plans in RAM. Historical plans have a different baseline."""

    def __init__(self):
        self._lock = Lock()
        self._plans = OrderedDict()

    def get(self, snapshot):
        """Compile once, also remembering a rejected revision until it changes."""
        revision = snapshot["revision"]
        with self._lock:
            if revision not in self._plans:
                try:
                    entry = RulePlan(snapshot)
                except ValueError as error:
                    entry = str(error)
                self._plans[revision] = entry
                if len(self._plans) > 2:
                    self._plans.popitem(last=False)
            self._plans.move_to_end(revision)
            entry = self._plans[revision]
        if isinstance(entry, str):
            raise ValueError(entry)
        return entry


_ingestion_plans = IngestionPlans()


def _ingestion_plan(raw, fallback_snapshot, live_snapshot):
    """Prefer live rules while keeping an invalid update out of ingestion."""
    published = read_json(raw, "published", fallback_snapshot)
    snapshot = live_snapshot or published
    try:
        plan = _ingestion_plans.get(snapshot)
    except ValueError:
        if snapshot == published:
            raise
        logger.warning(
            "New detection rules are invalid; continuing ingestion with published rules",
            exc_info=True,
        )
        return _ingestion_plans.get(published), False, False
    return (
        plan,
        snapshot["revision"] != published["revision"],
        live_snapshot is not None,
    )


def _prepare_observation(source, plan):
    """Calculate fields and rule contributions before taking the write lock."""
    document = parsed_source(source, plan.snapshot)
    tags, contributions = plan.evaluate(document, force=True, source=source)
    document["tag"] = tags
    document["scan_port"] = build_scan_port(
        source, document, plan, contributions=contributions
    )
    return source, document, contributions


def ingest_sources(
    raw, sources, fallback_snapshot, *, live_snapshot=None, on_batch=None
):
    """Journal and commit bounded groups, switching to single writes for GUI readers."""
    plan = generation = None
    for group in _source_groups(sources):
        offset = 0
        prepared = []
        while offset < len(group):
            active, recent = raw.mget(ACTIVE, GUI_SEARCH_RECENT)
            active = active or ""
            if plan is None or generation != active:
                plan, drift, journal_live = _ingestion_plan(
                    raw, fallback_snapshot, live_snapshot
                )
                generation = active
                prepared.clear()
            if not prepared:
                limit = 1 if recent else INGEST_IDLE_BATCH_SIZE
                prepared = [
                    _prepare_observation(source, plan)
                    for source in group[offset : offset + limit]
                ]
            with write_barrier():
                active, recent = raw.mget(ACTIVE, GUI_SEARCH_RECENT)
                if (active or "") != generation:
                    prepared.clear()
                    continue
                interactive = bool(recent)
                batch = prepared[:1] if interactive else prepared
                _ingest_batch(
                    raw,
                    generation,
                    plan.snapshot,
                    batch,
                    drift,
                    journal_live,
                    plan=plan,
                )
            count = len(batch)
            offset += count
            prepared = prepared[count:]
            if on_batch is not None:
                on_batch(count, interactive)


def _ingest_batch(
    raw, generation, snapshot, batch, rule_drift, journal_live_rules, *, plan
):
    """Caller owns the write barrier. Keep journal-before-write and input order."""
    client = GenerationClient(raw, generation, writable=True)
    job = read_json(raw, "job")
    documents = [document for _, document, _ in batch]
    uids = [document["uid"] for document in documents]
    journaling = job and job["phase"] != "done"
    before = []
    if journaling:
        before = _load_documents(client, uids)
    elif plan.uses_requested_names:
        before = _load_documents(client, uids, fields=requested_history.FIELDS)
    if journaling:
        journal = journal_id(job)
        pipe = raw.pipeline(transaction=True)
        pipe.srem(CONTROL + "deleted:" + journal, *uids)
        revision = snapshot["revision"]
        keep_revision = journal_live_rules and revision != processing_revision(job)
        if keep_revision:
            rules_key = CONTROL + "journal_rules:" + journal
            if not raw.hexists(rules_key, revision):
                pipe.hset(rules_key, revision, json.dumps(snapshot, sort_keys=True))
        entries = []
        for (source, _, _), image in zip(batch, before):
            entry = {"source": source, "before": image}
            if keep_revision:
                entry["rule_revision"] = revision
            entries.append(json.dumps(entry))
        pipe.rpush(CONTROL + "journal:" + journal, *entries)
        pipe.execute()
    if before:
        previous = [image["_contributions"] for image in before]
    else:
        pipe = client.pipeline(transaction=False)
        for uid in uids:
            pipe.get(f"contributions:{uid}")
        previous = [json.loads(value or "{}") for value in pipe.execute()]

    if plan.uses_requested_names:
        for i, ((source, document, _), image) in enumerate(zip(batch, before)):
            merge_history(document, image)
            if len(document["_requested_history"]) > 1:
                tags, contributions = plan.evaluate(document, force=True, source=source)
                document["tag"] = tags
                document["scan_port"] = build_scan_port(
                    source, document, plan, contributions=contributions
                )
                batch[i] = source, document, contributions
    index_for(client).add_documents_batch(documents)
    profile_id = _store_coverage_profile(raw, snapshot, rule_drift)
    pipe = client.pipeline()
    for (_, document, contributions), old in zip(batch, previous):
        _queue_document_metadata(
            pipe, document, contributions, old, profile_id, rule_drift
        )
    pipe.execute()


def ingest_indexer_sources(
    indexer, sources, *, live_snapshot=None, desired_revision=None, on_batch=None
):
    """Use the managed writer when enabled; leave legacy adapters unchanged."""
    if getattr(indexer, "accepts_source_documents", False) is not True:
        return False
    desired = live_snapshot
    if desired is None or desired_revision != desired["revision"]:
        desired = read_json(indexer.raw, "desired") or live_snapshot
    if desired is None:
        return False
    ingest_sources(
        indexer.raw,
        sources,
        desired,
        live_snapshot=live_snapshot or desired,
        on_batch=on_batch,
    )
    return True


def remove_document(client, uid, before):  # pylint: disable=too-many-locals
    """Remove both index directions, including inherited memberships on replay."""
    from netaddr import IPNetwork  # pylint: disable=import-outside-toplevel

    current = load_document(client, uid)
    pipe = client.pipeline()
    ips = {item.get("ip") for item in (current, before)} - {None, ""}
    ptrs = set(current.get("_ptr_seen", {})) | set(before.get("_ptr_seen", {}))
    for name in sorted(ptrs):
        pipe.srem(f"ptr:{name}", uid)
    if ptrs:
        for ip in sorted(ips):
            pipe.zrem(ptr_history_key(ip), *(f"{uid}|{name}" for name in sorted(ptrs)))
        pipe.delete(f"ptr_seen:{uid}")
    groups = set(current.get("_requested_history", {})) | set(
        before.get("_requested_history", {})
    )
    if groups:
        pipe.zrem(
            requested_history.TIMELINE, f"{uid}|", *(f"{uid}|{key}" for key in groups)
        )
        pipe.delete(f"requested_history:{uid}")
    for item in (current, before):
        for field in FIELDS:
            for value in item.get(field, []):
                pipe.srem(f"{field}:{value}", uid)
    for field in FIELDS:
        pipe.delete(f"{field}s:{uid}")
    for ip in ips:
        pipe.srem(f"ip:{ip}", uid)
        for mask in range(16, 25):
            network = str(IPNetwork(f"{ip}/{mask}").network) + f"/{mask}"
            pipe.srem(f"net:{network}", uid)
    contributions = client.get(f"contributions:{uid}")
    rule_ids = set(json.loads(contributions) if contributions else {}) | set(
        before.get("_contributions", {})
    )
    for rule_id in rule_ids:
        pipe.srem(f"rule_matches:{rule_id}", uid)
    pipe.srem("all_uids", uid)
    pipe.srem("rule_drift", uid)
    pipe.zrem("first_seen_index", uid)
    pipe.zrem("last_seen_index", uid)
    queue_scan_port(pipe, uid, None)
    pipe.delete(f"doc:{uid}", f"uid:{uid}", f"coverage:{uid}", f"contributions:{uid}")
    pipe.execute()
    for ip in ips:
        if not client.scard(f"ip:{ip}"):
            client.srem("all_ips", ip)


def delete_capture(raw, uid):
    """Controller deletion entry point; callers coordinate source retention."""
    with write_barrier():
        client = GenerationClient(raw, writable=True)
        before = load_document(client, uid)
        job = read_json(raw, "job")
        if job and job["phase"] != "done":
            journal = journal_id(job)
            raw.sadd(CONTROL + "deleted:" + journal, uid)
            raw.rpush(
                CONTROL + "journal:" + journal,
                json.dumps({"delete": uid, "before": before}),
            )
        remove_document(client, uid, before)


def queue_snapshot(raw, snapshot, full=False):
    """Polling committed SQL state repairs even a crash between save and enqueue."""
    # Serialize with cutover without taking the capture write barrier.
    with file_lock(state_directory() / "desired.lock"):
        pipe = raw.pipeline(transaction=True)
        pipe.set(DESIRED, json.dumps(snapshot, sort_keys=True))
        pipe.set(DESIRED_REVISION, snapshot["revision"])
        if full:
            pipe.set(CONTROL + "force_full", "1")
        pipe.execute()


def journal_id(job):
    """Find the journal retained across replacement of a staging generation."""
    return job.get("journal_id", job["id"])


PARSER_CHANGED = "Parser changed: resume with the original code before upgrading"


def resumable_parser_block(raw, job, desired):
    """Only reopen an exact parser mismatch after a compatible build is installed."""
    if (
        job.get("phase") != "blocked"
        or job.get("message") != PARSER_CHANGED
        or not job.get("id")
        or not processing_revision(job)
    ):
        return False
    inputs = read_json(raw, "g:" + job["id"] + ":inputs", {})
    frozen = inputs.get("snapshot") or job.get("snapshot") or {}
    return bool(
        frozen.get("code")
        and frozen.get("revision") == processing_revision(job)
        and same_parser_code(frozen["code"], desired.get("code"))
        and frozen.get("parser") == desired.get("parser")
    )


def processing_revision(job):
    """Read either compact job metadata or the original inline snapshot format."""
    return job.get("snapshot_revision") or job.get("snapshot", {}).get("revision")


def has_rule_drift(raw):
    """Detect reports tagged ahead of the published rules, including after a revert."""
    return bool(GenerationClient(raw).scard("rule_drift"))


def reconciliation_status(raw):
    """Return public operational state, never rule bodies or source documents."""
    desired = read_json(raw, "desired", {})
    published = read_json(raw, "published", {})
    job = read_json(raw, "job", {})
    failure = read_json(raw, "failure", {})
    if failure:
        job = dict(job, **failure)
    pending = desired.get("revision") != published.get("revision")
    inputs = read_json(raw, "g:" + job["id"] + ":inputs", {}) if job.get("id") else {}
    processing = inputs.get("snapshot", job.get("snapshot", {}))
    pending_rules = (
        sum(
            processing.get("rules", {}).get(key) != desired.get("rules", {}).get(key)
            for key in set(processing.get("rules", {})) | set(desired.get("rules", {}))
        )
        if processing
        else len(desired.get("rules", {}))
    )
    phase = job.get("phase", "waiting_for_scheduler")
    if not pending and published and phase in ("done", "waiting_for_scheduler"):
        pending = has_rule_drift(raw)
    if phase == "done" and pending:
        phase = "queued"
    elif not pending and published and phase in ("done", "waiting_for_scheduler"):
        phase = "up_to_date"
    counts = job.get("work_counts", {})
    work_counts = {
        key: counts.get(key, 0)
        for key in (
            "incremental_kvrocks",
            "incremental_nse",
            "coverage_reparse",
            "full_rebuild",
        )
    }
    processed = job.get("processed", 0)
    work_counts["other_or_unmeasured"] = processed - sum(work_counts.values())
    return {
        "phase": phase,
        "generation": job.get("id"),
        "processed": processed,
        "work_counts": work_counts,
        "total": job.get("total"),
        "revision": processing.get("revision", "")[:12],
        "pending_changes": pending_rules,
        "message": job.get("message", ""),
        "heartbeat": job.get("heartbeat"),
        "retry_at": job.get("retry_at"),
    }


def exact_anchor(client, criteria, coverage):
    """Select a positive indexed predicate only when its historical coverage is known."""
    anchors = []
    implicit_nmap = None
    for field, values in criteria.items():
        if (
            field.startswith("!")
            or "." in field
            or field in ("net", "http_headval", "nse_body")
        ):
            continue
        for value in values if isinstance(values, list) else [values]:
            value = str(value).strip().lower()
            if (
                field == "http_header"
                and value not in coverage["HTTP_HEADER_COLLECTION"]
            ):
                continue
            key = f"{field}:{value}"
            if key == "engine:nmap":
                # Only Masscan is stored. Prefer any direct index in this AND group.
                implicit_nmap = key
                continue
            anchors.append((client.scard(key), key))
    return min(anchors)[1] if anchors else implicit_nmap


class ReconciliationWorker:  # pylint: disable=too-many-instance-attributes
    """One resumable worker; supervisor owns start/stop and retry scheduling."""

    def __init__(self, raw, meili, batch_size=25, pause_seconds=0.1):
        self.raw = raw
        self.meili = meili
        self.batch_size = max(1, int(batch_size))
        self.pause_seconds = max(0.0, float(pause_seconds))
        self.stopping = False
        self.job = None
        self.plan = None
        self._journal_plan = None
        self._inputs_saved = False
        self._retag_check_at = 0
        self._retag_superseded = False
        self._delta_journal_checkpoint = None

    def checkpoint(self, *, new_job=False, **changes):
        """Publish progress only after corresponding durable writes succeed."""
        self.job.update(changes, heartbeat=time.time())
        if "snapshot" in self.job and (
            "candidate_sources" in changes or not self._inputs_saved
        ):
            inputs = {
                key: self.job[key]
                for key in ("snapshot", "previous", "candidate_sources")
            }
            # Never persist a compact job before its frozen inputs. A failed
            # creation leaves the old job and its journal visible to ingestion.
            pipe = self.raw.pipeline(transaction=True)
            if new_job:
                pipe.set(
                    f"{CONTROL}g:{self.job['id']}:parent",
                    "-" if self.job["full"] else self.job["parent"],
                )
                pipe.delete(CONTROL + "force_full")
            pipe.set(
                CONTROL + "g:" + self.job["id"] + ":inputs",
                json.dumps(inputs, sort_keys=True),
            )
            pipe.set(
                CONTROL + "job", json.dumps(self.progress_record(), sort_keys=True)
            )
            pipe.execute()
            self._inputs_saved = True
        else:
            write_json(self.raw, "job", self.progress_record())

    def progress_record(self):
        """Keep large frozen definitions out of frequently updated counters."""
        return {
            key: value
            for key, value in self.job.items()
            if key not in ("snapshot", "previous", "candidate_sources")
        }

    def restore_job(self, job):
        """Restore frozen inputs, upgrading inline jobs without taking newer rules."""
        self.job = job
        inputs = read_json(self.raw, "g:" + job["id"] + ":inputs")
        if inputs is None:
            if "snapshot" not in job:
                raise SnapshotInvalid(
                    "Missing frozen reconciliation inputs; cannot resume this staging "
                    "generation. Queue a full rebuild with tag_mgmt.py reindex --allrules --flush."
                )
            inputs = {
                key: job.get(key)
                for key in ("snapshot", "previous", "candidate_sources")
            }
        else:
            self._inputs_saved = True
        job.update(inputs, snapshot_revision=inputs["snapshot"]["revision"])
        if "candidate_source" not in job:
            # Older jobs scanned all_uids directly. Replan in the same staging
            # generation and replay its retained journal from the beginning.
            job.update(
                candidate_sources=None,
                candidate_source=0,
                candidate_cursor=0,
                candidates_ready=False,
                cursor=0,
                pending_uids=[],
                scan_complete=False,
                journal_offset=0,
                processed=0,
            )
            self.raw.delete(
                CONTROL + "candidates:" + job["id"], CONTROL + "processed:" + job["id"]
            )
            self.checkpoint(candidate_sources=None)

    def _fast_retag(self):
        """Classify by the frozen plan and source reads, including resumed jobs."""
        previous = self.job.get("previous")
        current = self.job["snapshot"]
        return (
            previous
            and not self.job["full"]
            and not self.job.get("uses_meilisearch", False)
            and self.job["phase"] != "reparsing"
            and same_parser_code(previous["code"], current["code"])
            and previous["parser"] == current["parser"]
            and not self.plan.needs_nse_source(previous={})
        )

    def _newer_rule_revision(self, desired):
        """Allow supersession only while both targets have the same parser."""
        current = self.job["snapshot"]
        return (
            desired
            and desired["revision"] != current["revision"]
            and same_parser_code(desired["code"], current["code"])
            and desired["rules"] != current["rules"]
            and desired["parser"] == current["parser"]
        )

    def retag_pending(self, *, checkpoint=False):
        """Poll compact revision metadata at checkpoints and during pacing waits."""
        if not self._fast_retag():
            return False
        now = time.monotonic()
        if checkpoint or now >= self._retag_check_at:
            self._retag_check_at = now + RETAG_POLL_SECONDS
            revision = self.raw.get(DESIRED_REVISION)
            self._retag_superseded = (
                revision is not None
                and revision != processing_revision(self.job)
                and self._newer_rule_revision(read_json(self.raw, "desired"))
            )
        return self._retag_superseded

    def _create_job(self, snapshot, previous, force_full, replaced):
        """Install a staging generation and attach the old journal atomically."""
        parent = self.raw.get(ACTIVE) or ""
        if not self.raw.execute_command("COMMAND", "INFO", "COPY"):
            raise RuntimeError("Online index generations require Kvrocks COPY support")
        # A replaced full build still owes an inventory of Meili-only captures.
        full = force_full or not previous or bool(replaced and replaced.get("full"))
        job = {
            "id": uuid4().hex,
            "parent": parent,
            "snapshot": snapshot,
            "snapshot_revision": snapshot["revision"],
            "previous": previous,
            "full": full,
            "ordered_candidates": not full,
            "phase": "scanning",
            "cursor": 0,
            "pending_uids": [],
            "scan_complete": False,
            "journal_offset": 0,
            "processed": 0,
            "total": int(GenerationClient(self.raw, parent).scard("all_uids")),
            "attempts": 0,
            "candidate_sources": None,
            "candidate_source": 0,
            "candidate_cursor": 0,
            "candidates_ready": False,
        }
        if replaced:
            journal = journal_id(replaced)
            job.update(
                journal_id=journal,
                journal_rebase_until=self.raw.llen(CONTROL + "journal:" + journal),
            )
        self.job = job
        try:
            self.checkpoint(new_job=True, candidate_sources=None)
        except Exception:
            # The transaction may have committed before losing its reply. Reload
            # durable state on retry instead of checkpointing either job here.
            self.job = None
            raise

    def start(self, *, supersede=False):
        """Resume immutable inputs or establish a new generation and journal."""
        self._inputs_saved = False
        self._journal_plan = None
        self._retag_check_at = 0
        self._retag_superseded = False
        with write_barrier(background=True), file_lock(
            state_directory() / "desired.lock"
        ):
            job = read_json(self.raw, "job")
            desired = read_json(self.raw, "desired", {})
            force_full = bool(self.raw.get(CONTROL + "force_full"))
            if job and job["phase"] == "done":
                job = None
            replace_blocked = (
                job
                and job["phase"] == "blocked"
                and (
                    (
                        processing_revision(job)
                        and desired.get("revision") != processing_revision(job)
                        and not resumable_parser_block(self.raw, job, desired)
                    )
                    or force_full
                )
            )
            replace_fast = (
                supersede and self._fast_retag() and self._newer_rule_revision(desired)
            )
            if job and not (replace_blocked or replace_fast):
                self.restore_job(job)
                if not same_parser_code(job["snapshot"]["code"], code_revision()):
                    raise SnapshotInvalid(PARSER_CHANGED)
            else:
                previous = read_json(self.raw, "published")
                if not desired or (
                    not job
                    and not force_full
                    and previous == desired
                    and not has_rule_drift(self.raw)
                ):
                    return False
                self._create_job(desired, previous, force_full, job)
        try:
            self.plan = RulePlan(self.job["snapshot"], self.job.get("previous"))
        except ValueError as error:
            raise SnapshotInvalid(str(error)) from error
        self.raw.delete(CONTROL + "failure")
        self.checkpoint(
            message="",
            retry_at=None,
            phase="scanning" if not self.job["scan_complete"] else "catching_up",
        )
        return True

    def candidate_sources(self):
        """Use proven exact positive anchors; otherwise retain the full scope."""
        if self.job["full"]:
            return ["all_uids", "@meili"]
        previous = self.job.get("previous") or {}
        if not same_parser_code(previous.get("code"), self.job["snapshot"]["code"]):
            return ["all_uids"]
        if previous.get("parser") != self.job["snapshot"]["parser"]:
            return ["all_uids"]
        client = GenerationClient(self.raw, self.job["parent"])
        sources = {"rule_drift"}
        changed = self.plan.changed | (
            set(previous.get("rules", {})) - set(self.plan.rules)
        )
        for rule_id in changed:
            sources.add(f"rule_matches:{rule_id}")
            if rule_id not in self.plan.rules:
                continue
            for criteria in iter_criteria(self.plan.rules[rule_id]["criteria_groups"]):
                if any(
                    field.removeprefix("!").split(".")[0] == "tag" for field in criteria
                ):
                    return ["all_uids"]
                anchor = exact_anchor(client, criteria, previous["parser"])
                if anchor is None:
                    return ["all_uids"]
                sources.add(anchor)
        return sorted(sources)

    def candidate_count(self):
        """Count planned candidates in the current or legacy queue format."""
        count = self.raw.zcard if self.job.get("ordered_candidates") else self.raw.scard
        return int(count(CONTROL + "candidates:" + self.job["id"]))

    def prepare_candidates_batch(self):
        """Plan UID batches; incremental work uses the existing timestamp index."""
        if self.job["candidate_sources"] is None:
            self.checkpoint(
                candidate_sources=self.candidate_sources(), phase="planning", total=None
            )
        sources = self.job["candidate_sources"]
        position = self.job["candidate_source"]
        if position >= len(sources):
            total = self.candidate_count()
            self.checkpoint(
                candidates_ready=True,
                phase="scanning",
                total=total,
                planned_total=total,
            )
            return
        key = sources[position]
        cursor = self.job["candidate_cursor"]
        client = GenerationClient(self.raw, self.job["parent"])
        if key == "@meili":
            page = self.meili.get_documents(
                {"offset": cursor, "limit": self.batch_size, "fields": ["id"]}
            )
            values = [str(dict(item)["id"]) for item in page.results]
            next_cursor = cursor + len(values) if len(values) == self.batch_size else 0
        elif key == "engine:nmap":
            # Stream the complement; a checkpoint still advances on an all-Masscan page.
            next_cursor, page = client.sscan(
                "all_uids", cursor=cursor, count=self.batch_size
            )
            values = list(index_for(client).get_engine_uids("nmap", scoped_uids=page))
        else:
            next_cursor, values = client.sscan(
                key, cursor=cursor, count=self.batch_size
            )
        if values:
            candidates = CONTROL + "candidates:" + self.job["id"]
            if self.job.get("ordered_candidates"):
                timestamp_key = client.resolve_many(["last_seen_index"])[
                    "last_seen_index"
                ]
                timestamps = self.raw.zmscore(timestamp_key, values)
                self.raw.zadd(
                    candidates,
                    {
                        uid: stamp if stamp is not None else "-inf"
                        for uid, stamp in zip(values, timestamps)
                    },
                    nx=True,
                )
            else:
                self.raw.sadd(candidates, *values)
        self.checkpoint(
            candidate_cursor=int(next_cursor),
            candidate_source=position if next_cursor else position + 1,
        )

    def process_uid(self, uid):
        """Process a capture and report its path on the first acknowledged write."""
        if self.raw.sismember(CONTROL + "deleted:" + journal_id(self.job), uid):
            self.raw.sadd(CONTROL + "processed:" + self.job["id"], uid)
            return None
        base = GenerationClient(self.raw, self.job["parent"])
        profile_id = base.get(f"coverage:{uid}")
        profile = read_json(self.raw, "coverage:" + profile_id) if profile_id else None
        rule_drift = bool(profile and profile.get("rule_revision"))
        reparse = self.job["full"] or not self.plan.covered(profile)
        values = base.get(f"contributions:{uid}")
        previous = json.loads(values) if values is not None else None
        can_compare = (
            reparse
            and bool(profile and profile.get("code"))
            and previous is not None
            and self._delta_journal_checkpoint is not None
        )
        document = (
            load_document(base, uid, preserve_storage=True)
            if can_compare
            else load_document(base, uid)
        )
        force = (
            reparse
            or rule_drift
            or (
                self.plan.uses_requested_names
                and len(document.get("_requested_history", {})) > 1
            )
        )
        previous_port = None if reparse else read_scan_ports(base, [uid]).get(uid)
        needs_source = reparse or self.plan.needs_nse_source(previous, force)
        self.job["phase"] = "reparsing" if needs_source else "retagging"
        source = None
        if needs_source:
            self.job["uses_meilisearch"] = True
            source = self.meili.get_document(uid)
            source = source if isinstance(source, dict) else vars(source)
        before = None
        if reparse:
            parsed = parsed_source(source, self.job["snapshot"])
            # Meilisearch does not contain accumulated historical timestamps.
            merge_history(parsed, document, self.job["snapshot"]["parser"])
            if can_compare and unchanged_capture_fields(document, parsed):
                before = document
            document = parsed
        tags, contributions = self.plan.evaluate(
            document, previous, force=force, source=source
        )
        document["tag"] = tags
        if source is not None or previous_port is not None:
            document["scan_port"] = build_scan_port(
                source, document, self.plan, previous_port, contributions=contributions
            )
        target = GenerationClient(self.raw, self.job["id"], writable=True)
        clear_drift = False if rule_drift else None
        with write_barrier(background=True):
            if before is not None and self._can_save_reparse_delta(target, uid):
                save_reparse_delta(
                    target,
                    document,
                    contributions,
                    self.job["snapshot"],
                    before,
                    clear_drift,
                )
            else:
                save_document(
                    target,
                    document,
                    contributions,
                    self.job["snapshot"],
                    full=reparse,
                    rule_drift=clear_drift,
                )
            first_write = self.raw.sadd(CONTROL + "processed:" + self.job["id"], uid)
        if not first_write:
            return None
        if reparse:
            return "full_rebuild" if self.job["full"] else "coverage_reparse"
        return "incremental_nse" if needs_source else "incremental_kvrocks"

    def _can_save_reparse_delta(self, target, uid):
        """Reject a changed parent or a capture already written in this staging job."""
        journal, offset = self._delta_journal_checkpoint
        pipe = self.raw.pipeline(transaction=False)
        pipe.llen(journal)
        pipe.smismember(
            target.owned(target.generation),
            [
                f"{field}:{uid}"
                for field in ("doc", "tags", "contributions", "coverage")
            ],
        )
        current_offset, staged = pipe.execute()
        return current_offset == offset and not any(staged)

    def _claim_candidates(self):
        """Persist the newest batch and dequeue it in the same transaction."""
        key = CONTROL + "candidates:" + self.job["id"]
        if self.job.get("ordered_candidates"):
            uids = self.raw.zrevrange(key, 0, self.batch_size - 1)
            if not uids:
                self.checkpoint(scan_complete=True)
                return
            self.job.update(pending_uids=uids, heartbeat=time.time())
            pipe = self.raw.pipeline(transaction=True)
            pipe.zrem(key, *uids)
            pipe.set(
                CONTROL + "job", json.dumps(self.progress_record(), sort_keys=True)
            )
            try:
                pipe.execute()
            except Exception:
                # Retry must reload the queue and checkpoint together after an
                # uncertain EXEC reply.
                self.job = None
                raise
        else:
            cursor, uids = self.raw.sscan(
                key, self.job["cursor"], count=self.batch_size
            )
            self.checkpoint(
                cursor=int(cursor), pending_uids=list(uids), scan_complete=not cursor
            )

    def scan_batch(self):
        """Process a bounded batch, resuming any claimed work first."""
        if not self.job["pending_uids"]:
            self._claim_candidates()
        pending = self.job["pending_uids"]
        batch = pending[: self.batch_size]
        done = (
            self.raw.smismember(CONTROL + "processed:" + self.job["id"], batch)
            if batch and self.job.get("ordered_candidates")
            else [False] * len(batch)
        )
        if batch and not self.job["full"]:
            journal = CONTROL + "journal:" + journal_id(self.job)
            # Take the starting offset between foreground writes. Every later
            # parent mutation must append to this journal before writing.
            with write_barrier(background=True):
                self._delta_journal_checkpoint = (journal, self.raw.llen(journal))
        completed = 0
        work_counts = Counter(self.job.get("work_counts", {}))
        try:
            for uid, already_done in zip(batch, done):
                if self.stopping:
                    break
                if not already_done:
                    path = self.process_uid(uid)
                    if path is not None:
                        work_counts[path] += 1
                completed += 1
        finally:
            self._delta_journal_checkpoint = None
        self.checkpoint(
            pending_uids=pending[completed:],
            processed=int(self.raw.scard(CONTROL + "processed:" + self.job["id"])),
            work_counts=dict(work_counts),
        )

    def _plan_for_journal(self, revision):
        """Keep a live report's rules when an older historical revision publishes."""
        if not revision or revision == self.plan.snapshot["revision"]:
            return self.plan
        if (
            self._journal_plan is None
            or self._journal_plan.snapshot["revision"] != revision
        ):
            key = CONTROL + "journal_rules:" + journal_id(self.job)
            serialized = self.raw.hget(key, revision)
            if serialized is None:
                raise SnapshotInvalid("Missing rule snapshot for a journaled capture")
            self._journal_plan = RulePlan(json.loads(serialized))
        return self._journal_plan

    def replay_batch(self):
        """Bound catch-up; publication barrier runs only when the backlog is empty."""
        key = CONTROL + "journal:" + journal_id(self.job)
        offset = self.job["journal_offset"]
        entries = self.raw.lrange(key, offset, offset + self.batch_size - 1)
        for serialized in entries:
            if self.stopping:
                return False
            entry = json.loads(serialized)
            if "delete" in entry:
                target = GenerationClient(self.raw, self.job["id"], writable=True)
                with write_barrier(background=True):
                    remove_document(target, entry["delete"], entry["before"])
                    self.checkpoint(journal_offset=self.job["journal_offset"] + 1)
                continue
            plan = self.plan
            if self.job["journal_offset"] >= self.job.get("journal_rebase_until", 0):
                plan = self._plan_for_journal(entry.get("rule_revision"))
            snapshot = plan.snapshot
            document = parsed_source(entry["source"], snapshot)
            before = entry["before"]
            # A legacy before-image can lack dates recovered during the rebuild.
            # Read only the staging copy. An inherited key may include later live writes.
            staged = self.raw.get(
                generation_prefix(self.job["id"])
                + f"requested_history:{document['uid']}"
            )
            merge_history(
                document,
                before,
                snapshot["parser"],
                staged_groups=json.loads(staged) if staged else None,
            )
            tags, contributions = plan.evaluate(
                document, force=True, source=entry["source"]
            )
            document["tag"] = tags
            document["scan_port"] = build_scan_port(
                entry["source"], document, plan, contributions=contributions
            )
            target = GenerationClient(self.raw, self.job["id"], writable=True)
            with write_barrier(background=True):
                save_document(
                    target,
                    document,
                    contributions,
                    snapshot,
                    old=before,
                    rule_drift=snapshot["revision"] != self.job["snapshot"]["revision"],
                )
                self.checkpoint(journal_offset=self.job["journal_offset"] + 1)
        if entries:
            return False
        with write_barrier(background=True), file_lock(
            state_directory() / "desired.lock"
        ):
            if self._fast_retag() and self._newer_rule_revision(
                read_json(self.raw, "desired")
            ):
                self._retag_superseded = True
                self._retag_check_at = time.monotonic() + RETAG_POLL_SECONDS
                return False
            if self.raw.llen(key) != self.job["journal_offset"]:
                return False
            if (
                int(self.raw.scard(CONTROL + "processed:" + self.job["id"]))
                != self.job["planned_total"]
            ):
                raise RuntimeError(
                    "Candidate processing is incomplete; refusing publication"
                )
            if (self.raw.get(ACTIVE) or "") != self.job["parent"]:
                raise RuntimeError("Active generation changed outside reconciliation")
            self.job.update(phase="done", message="", heartbeat=time.time())
            pipe = self.raw.pipeline(transaction=True)
            pipe.set(ACTIVE, self.job["id"])
            pipe.set(
                CONTROL + "published", json.dumps(self.job["snapshot"], sort_keys=True)
            )
            pipe.set(
                CONTROL + "job", json.dumps(self.progress_record(), sort_keys=True)
            )
            pipe.execute()
        return True

    def _record_worker_failure(self, error):
        """Persist the failure without rewriting an uncertain checkpoint."""
        if not self.job:
            write_json(
                self.raw,
                "failure",
                {
                    "phase": "failed",
                    "retry_at": time.time() + 60,
                    "message": "Unable to start indexing; check backend capabilities and worker logs.",
                },
            )
            return
        attempts = self.job.get("attempts", 0) + 1
        invalid = isinstance(error, SnapshotInvalid)
        self.checkpoint(
            phase="blocked" if invalid else "failed",
            attempts=attempts,
            message=(
                str(error)
                if invalid
                else "Index update failed; retained active generation. Check worker logs."
            ),
            retry_at=time.time() + min(3600, 30 * 2 ** min(attempts, 7)),
        )
        # A previous startup failure must not mask this job's blocked status.
        self.raw.delete(CONTROL + "failure")

    def run(self):
        """Run to completion or graceful stop, checkpointing failures for retry."""
        with file_lock(state_directory() / "worker.lock", blocking=False):
            try:
                if not self.start():
                    return
                while not self.stopping:
                    parent_pid = os.environ.get("PLUM_INDEX_PARENT_PID")
                    if parent_pid and os.getppid() != int(parent_pid):
                        self.stopping = True
                        break
                    if self._retag_superseded or self.retag_pending(checkpoint=True):
                        if not self.start(supersede=True):
                            return
                        continue
                    if not self.job["candidates_ready"]:
                        self.prepare_candidates_batch()
                    elif self.job["pending_uids"] or not self.job["scan_complete"]:
                        self.scan_batch()
                    else:
                        self.checkpoint(phase="catching_up", total=None)
                        if self.replay_batch():
                            return
                    time.sleep(self.pause_seconds)
                self.checkpoint(phase="paused", message="Stopped after checkpoint")
            except Exception as error:
                if self.job and self.raw.get(ACTIVE) == self.job["id"]:
                    return
                self._record_worker_failure(error)
                raise
