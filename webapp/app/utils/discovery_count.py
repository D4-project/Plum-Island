"""Count distinct Search Scans IPs and retain small, owner-scoped polling results."""

import json
import logging
import threading
import time
from uuid import uuid4

from app.utils.index_generations import CONTROL, lease_reader_generation, pinned_read
from app.utils.kvrocks import KVrocksIndexer
from app.utils.requested_search import RequestedMatches
from app.utils.search_plan import CandidatePlanner

logger = logging.getLogger(__name__)
COUNT_SLOT = threading.BoundedSemaphore(1)
BATCH_SIZE = 2048
MAX_SECONDS = 1800
RUNNING_TTL = 300
RESULT_TTL = 3600


def count_ips(indexer, criteria, window, limit, progress):
    """Count matching UID-to-IP mappings in the inclusive last_seen window."""
    planner = CandidatePlanner(indexer, criteria)
    scoped = RequestedMatches.load(
        indexer, criteria, window["from_ts"], window["to_ts"], progress=progress
    )
    ips = set(scoped.rows)
    observations = sum(map(len, scoped.rows.values()))
    examined = offset = 0
    upper = window["to_ts"]
    while True:
        progress(examined)
        entries = indexer.r.zrevrangebyscore(
            "last_seen_index",
            upper,
            window["from_ts"],
            start=offset,
            num=BATCH_SIZE,
            withscores=True,
        )
        if not entries:
            break
        matched = planner.execute_batch(uid for uid, _ in entries)
        groups = indexer.get_ip_from_uids(
            matched - scoped.shared if scoped.shared else matched
        )
        examined += len(entries)
        ips.update(groups)
        observations += sum(map(len, groups.values()))
        if limit is not None and len(ips) >= limit:
            return {
                "count": limit,
                "matched_observations": None,
                "limit_reached": True,
                "observations_examined": examined,
            }
        if len(entries) < BATCH_SIZE:
            break
        oldest = entries[-1][1]
        offset = (offset if oldest == upper else 0) + sum(
            score == oldest for _, score in entries
        )
        upper = oldest
    return {
        "count": min(len(ips), limit) if limit is not None else len(ips),
        "matched_observations": (
            None if limit is not None and len(ips) >= limit else observations
        ),
        "limit_reached": limit is not None and len(ips) >= limit,
        "observations_examined": examined,
    }


def read_count(raw, owner, count_id):
    """Read only the caller's progress or final scalar counts, across web workers."""
    value = raw.get(f"{CONTROL}discovery:count:{owner}:{count_id}")
    return json.loads(value) if value is not None else None


def start_count(config, owner, criteria, window, limit):
    """Start one bounded worker; quick queries finish in the initial response."""
    indexer = KVrocksIndexer(config["KVROCKS_HOST"], config["KVROCKS_PORT"])
    count_id = uuid4().hex
    key = f"{CONTROL}discovery:count:{owner}:{count_id}"
    state = {
        "status": "running",
        "count_id": count_id,
        "time_range": window,
        "observations_examined": 0,
        "result_limit": limit,
    }

    @pinned_read
    def run():
        started = last_update = time.monotonic()

        def progress(examined):
            nonlocal last_update
            now = time.monotonic()
            if now - started > MAX_SECONDS:
                raise TimeoutError("Count deadline exceeded")
            if now - last_update >= 10:
                state["observations_examined"] = examined
                if not indexer.raw.set(key, json.dumps(state), ex=RUNNING_TTL, xx=True):
                    raise TimeoutError("Count status expired")
                last_update = now

        try:
            # Register this reader before leasing its generation for a long count.
            indexer.r.chain()
            lease_reader_generation(config, MAX_SECONDS + RUNNING_TTL)
            totals = count_ips(indexer, criteria, window, limit, progress)
            state.update(status="done", **totals)
        except Exception as error:  # pylint: disable=broad-exception-caught
            logger.error("Discovery count failed (%s)", type(error).__name__)
            state["status"] = "failed"
        finally:
            try:
                indexer.raw.set(key, json.dumps(state), ex=RESULT_TTL, xx=True)
            except Exception as error:  # pylint: disable=broad-exception-caught
                logger.error(
                    "Could not save Discovery count (%s)", type(error).__name__
                )
            finally:
                COUNT_SLOT.release()

    # Ownership of the slot passes to the worker after Thread.start succeeds.
    if not COUNT_SLOT.acquire(blocking=False):  # pylint: disable=consider-using-with
        return None
    try:
        indexer.raw.set(key, json.dumps(state), ex=RUNNING_TTL)
        worker = threading.Thread(target=run, daemon=True, name="plum-discovery-count")
        worker.start()
    except BaseException:
        COUNT_SLOT.release()
        raise
    worker.join(timeout=1)
    return read_count(indexer.raw, owner, count_id)
