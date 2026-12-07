"""Nightly, port-scoped detection statistics. HTTP readers only open the snapshot."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from plum_antibodies import MAX_WEB_SERVER_NAME_LENGTH

from app.utils.index_generations import (
    ACTIVE,
    CONTROL,
    GenerationClient,
    file_lock,
    read_json,
)

WINDOW = 30 * 86400
BATCH = 512
CACHE_FILE = "detection-stats-tcp-tags-v2.json"
OVERVIEW_FILE = "stats-overview.json"
REFRESH_REQUEST = "detection-stats.requested"
REFRESH_LOCK = "detection-stats.lock"
WEB_COLORS = ("#74adab", "#8ba6d1", "#d4ac80", "#a297ca", "#86b692", "#d696a3")
NEUTRAL = "#98a4b0"
CHART_TAGS = ("proto:http", "type:webserver", "proto:tls", "proto:pqc_ready")


def read_snapshot(directory, filename=CACHE_FILE):
    """Read a published statistics snapshot, including after a restart."""
    try:
        with (directory / filename).open(encoding="utf-8") as handle:
            snapshot = json.load(handle)
    except FileNotFoundError:
        return None
    if filename == CACHE_FILE:
        _shorten_web_labels(snapshot["web"])
    return snapshot


def publish_snapshot(directory, filename, snapshot):
    """Readers see either the previous complete file or the new one."""
    with TemporaryDirectory(dir=directory) as work:
        candidate = Path(work) / filename
        candidate.write_text(json.dumps(snapshot), encoding="utf-8")
        candidate.replace(directory / filename)


def request_snapshot(directory):
    """Queue at most one manual run in the directory shared with the scheduler."""
    try:
        with file_lock(directory / REFRESH_LOCK, shared=True, blocking=False):
            (directory / REFRESH_REQUEST).touch(exist_ok=False)
    except FileExistsError:
        return "already_queued"
    except BlockingIOError:
        return "running"
    return "queued"


def _utc(timestamp):
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime(
        "%Y-%m-%d %H:%M UTC"
    )


def _chart(rows):
    total = sum(count for _, count, _ in rows)
    slices = []
    seen = 0
    for label, count, color in rows:
        percent = 100 * count / total if total else 0
        path = ""
        if 0 < count < total:
            start = math.tau * seen / total
            end = math.tau * (seen + count) / total
            x1, y1 = 50 + 49 * math.sin(start), 50 - 49 * math.cos(start)
            x2, y2 = 50 + 49 * math.sin(end), 50 - 49 * math.cos(end)
            path = f"M50 50 L{x1:.6f} {y1:.6f} A49 49 0 {int(count * 2 > total)} 1 {x2:.6f} {y2:.6f} Z"
        slices.append(
            {
                "label": label,
                "count": count,
                "color": color,
                "percent": percent,
                "path": path,
            }
        )
        seen += count
    return {"total": total, "slices": slices}


def _shorten_web_labels(chart):
    """Keep legacy labels short and distinct after counting by full product name."""
    limit = MAX_WEB_SERVER_NAME_LENGTH
    slices = chart["slices"]
    used = {row["label"] for row in slices if len(row["label"]) <= limit}
    for row in slices:
        name = row["label"]
        if len(name) <= limit:
            continue
        short = name[: limit - 1] + "…"
        number = 1
        while short in used:
            number += 1
            suffix = f"…{number}"
            short = name[: limit - len(suffix)] + suffix
        row["label"] = short
        used.add(short)


class DetectionCounts:
    """Consume newest first. A less informative scan can establish membership only."""

    def __init__(self, rules):
        self.web = {}
        self.tls = {}
        self.web_products = {}
        other_products = set()
        for rule_id, rule in rules.items():
            tags = set(rule["tags"])
            products = {tag[8:] for tag in tags if tag.startswith("product:")}
            if "type:webserver" in tags:
                self.web_products[rule_id] = products
            else:
                other_products.update(products)
        self.unambiguous = set().union(*self.web_products.values()) - other_products

    def observe(self, endpoint, tags, contributions):
        """Keep the newest web product and whether the endpoint ever had a PQC tag."""
        if "proto:http" in tags or "type:webserver" in tags:
            if self.web.setdefault(endpoint, None) is None and "type:webserver" in tags:
                products = {
                    product
                    for rule in contributions
                    for product in self.web_products.get(rule, ())
                    if f"product:{product}" in tags
                }
                if not contributions:
                    products = {
                        tag[8:] for tag in tags if tag.startswith("product:")
                    } & self.unambiguous
                if products:
                    self.web[endpoint] = (
                        next(iter(products)) if len(products) == 1 else "Other"
                    )
        if "proto:pqc_ready" in tags:
            self.tls[endpoint] = True
        elif "proto:tls" in tags:
            self.tls.setdefault(endpoint, False)

    def snapshot(self, end, missing):
        """Keep long tails bounded and include every endpoint in its denominator."""
        counts = Counter(self.web.values())
        products = sorted(
            (name for name in counts if name not in (None, "Other")),
            key=lambda name: (-counts[name], name),
        )[: len(WEB_COLORS)]
        names = {"httpd": "Apache HTTP Server", "nginx": "nginx"}
        web = [
            (names.get(name, name), counts[name], color)
            for name, color in zip(products, WEB_COLORS)
        ]
        web.append(
            ("Other", len(self.web) - sum(count for _, count, _ in web), NEUTRAL)
        )
        web_chart = _chart(web)
        _shorten_web_labels(web_chart)
        pqc_ready = sum(self.tls.values())
        return {
            "start": _utc(end - WINDOW),
            "end": _utc(end),
            "published": _utc(time.time()),
            "web": web_chart,
            "tls": _chart(
                [
                    ("TLS only", len(self.tls) - pqc_ready, NEUTRAL),
                    ("PQC ready", pqc_ready, "#74adab"),
                ]
            ),
            "missing_sources": missing,
        }


def _matching_tags(client, uids):
    """Use the reverse tag indexes so unrelated scans need no document reads."""
    pipe = client.pipeline(transaction=False)
    for tag in CHART_TAGS:
        pipe.smismember(f"tag:{tag}", uids)
    matches = {}
    for tag, membership in zip(CHART_TAGS, pipe.execute()):
        for uid, present in zip(uids, membership):
            if present:
                matches.setdefault(uid, set()).add(tag)
    return matches


def _legacy_endpoints(client, uids):
    """Older tagged observations can identify their endpoint via the transport index."""
    if not uids:
        return {}
    pipe = client.pipeline(transaction=False)
    for uid in uids:
        pipe.smembers(f"port_protocols:{uid}")
    endpoints = {}
    for uid, pairs in zip(uids, pipe.execute()):
        if len(pairs) == 1:
            protocol, _, number = next(iter(pairs)).partition("/")
            endpoints[uid] = {"protocol": protocol, "open_tcp_port": number}
    return endpoints


def _tagged_endpoints(client, selected):
    """Resolve the port/IP for each tagged UID, preserving chronological order."""
    pipe = client.pipeline(transaction=False)
    pipe.mget(*(f"uid:{uid}" for uid in selected))
    pipe.mget(*(f"scan_port:{uid}" for uid in selected))
    ips, encoded = pipe.execute()
    legacy = [uid for uid, value in zip(selected, encoded) if not value]
    recovered = _legacy_endpoints(client, legacy)

    missing = 0
    observations = []
    for uid, ip, value in zip(selected, ips, encoded):
        summary = json.loads(value) if value else recovered.get(uid)
        if not summary or not ip:
            missing += 1
            continue
        if summary.get("protocol") != "tcp" or summary.get("open") is False:
            continue
        number = summary.get(
            "open_tcp_port", summary.get("port") if summary.get("open") else None
        )
        if number is None:
            continue
        try:
            number = int(number)
            address = str(ip_address(ip.strip()))
        except (ValueError, TypeError):
            missing += 1
            continue
        if not 1 <= number <= 65535:
            missing += 1
            continue
        observations.append((uid, (number, address), summary.get("tags")))
    return observations, missing


def _add_page(counts, client, uids):
    matches = _matching_tags(client, uids)
    if not matches:
        return 0
    observations, missing = _tagged_endpoints(
        client, [uid for uid in uids if uid in matches]
    )
    pipe = client.pipeline(transaction=False)
    products_needed = set()
    for uid, endpoint, port_tags in observations:
        if "type:webserver" in matches[uid] and counts.web.get(endpoint) is None:
            products_needed.add(uid)
            pipe.get(f"contributions:{uid}")
            if port_tags is None:
                pipe.smembers(f"tags:{uid}")

    proofs = iter(pipe.execute() if products_needed else ())
    for uid, endpoint, port_tags in observations:
        tags = matches[uid]
        contributions = {}
        if uid in products_needed:
            contributions = json.loads(next(proofs) or "{}")
            products = port_tags if port_tags is not None else next(proofs)
            tags.update(tag for tag in products if tag.startswith("product:"))
        counts.observe(endpoint, tags, contributions)
    return missing


def _history_pages(client, end):
    upper, offset, anchor = end, 0, None
    while True:
        if offset and client.zrevrangebyscore(
            "last_seen_index", upper, upper, start=offset - 1, num=1
        ) != [anchor]:
            offset = 0
        rows = client.zrevrangebyscore(
            "last_seen_index",
            upper,
            end - WINDOW,
            start=offset,
            num=BATCH,
            withscores=True,
        )
        if not rows:
            return
        yield [uid for uid, _ in rows]
        anchor, last = rows[-1]
        offset = (offset if last == upper else 0) + sum(
            score == last for _, score in rows
        )
        upper = last


def _foreground_busy(raw):
    now = time.time()
    pipe = raw.pipeline(transaction=False)
    for kind in ("search", "ingestion"):
        pipe.zcount(CONTROL + "activity:" + kind, now, "+inf")
    return any(pipe.execute())


@contextmanager
def statistics_refresh(directory, requested_only):
    """Claim one nightly or manual run for both cached tabs."""
    with file_lock(directory / REFRESH_LOCK, blocking=False):
        try:
            (directory / REFRESH_REQUEST).unlink()
        except FileNotFoundError:
            if requested_only:
                yield False
                return
        yield True


def refresh_snapshot(raw, directory, stopping):
    """Calculate the detection charts while the scheduler owns the refresh lock."""
    end = int(time.time())
    generation = raw.get(ACTIVE) or ""
    published = read_json(raw, "published") or read_json(raw, "desired") or {}
    counts = DetectionCounts(published.get("rules", {}))
    client = GenerationClient(raw, generation)
    missing = 0
    pages = _history_pages(client, end)
    while not stopping():
        if (raw.get(ACTIVE) or "") != generation:
            return
        if _foreground_busy(raw):
            time.sleep(1)
            continue
        uids = next(pages, None)
        if uids is None:
            snapshot = counts.snapshot(end, missing)
            # Retag publication switches the active generation under this lock.
            with file_lock(directory / "desired.lock", shared=True):
                if (raw.get(ACTIVE) or "") == generation:
                    publish_snapshot(directory, CACHE_FILE, snapshot)
            return
        missing += _add_page(counts, client, uids)
