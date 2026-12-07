"""Nightly, port-scoped detection statistics. HTTP readers only open the snapshot."""

from collections import Counter
from datetime import datetime, timezone
from ipaddress import ip_address
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
import time

from app.utils.cipher_audit import AUDIT_IDS, port_pqc_result
from app.utils.index_generations import (
    ACTIVE,
    CONTROL,
    GenerationClient,
    file_lock,
    read_json,
)

WINDOW = 30 * 86400
BATCH = 128
CACHE_FILE = "detection-stats-tcp.json"
REFRESH_REQUEST = "detection-stats.requested"
REFRESH_LOCK = "detection-stats.lock"
WEB_COLORS = ("#74adab", "#8ba6d1", "#d4ac80", "#a297ca", "#86b692", "#d696a3")
NEUTRAL = "#98a4b0"
TLS_LABELS = {
    "confirmed": ("Post-quantum confirmed", "#74adab"),
    "negative": ("Tested negative", "#d4ac80"),
    "unknown": ("Unknown", NEUTRAL),
}


def read_snapshot(directory):
    """Read the last successfully published charts, including after a restart."""
    try:
        with (directory / CACHE_FILE).open(encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None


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

    def observe(self, endpoint, tags, contributions, audit):
        """Retain the latest informative evidence for each observed open endpoint."""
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
        if audit or "proto:tls" in tags or "proto:pqc_ready" in tags:
            if self.tls.setdefault(endpoint, None) is None:
                if audit in ("confirmed", "negative"):
                    self.tls[endpoint] = audit
                elif "proto:pqc_ready" in tags:
                    self.tls[endpoint] = "confirmed"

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
        tls = Counter(value or "unknown" for value in self.tls.values())
        return {
            "start": _utc(end - WINDOW),
            "end": _utc(end),
            "published": _utc(time.time()),
            "web": _chart(web),
            "tls": _chart(
                [(label, tls[key], color) for key, (label, color) in TLS_LABELS.items()]
            ),
            "missing_sources": missing,
        }


def _fetch_ports(index, uids, script_fields):
    """Fetch only port metadata. Large text is requested separately for old audits."""
    if not uids:
        return {}
    fields = [
        "id",
        "body.ports.portid",
        "body.ports.protocol",
        "body.ports.state.state",
        *(f"body.ports.scripts.{field}" for field in script_fields),
    ]
    page = index.get_documents({"ids": uids, "limit": len(uids), "fields": fields})
    result = {}
    for item in page.results:
        source = dict(item)
        ports = (source.get("body") or {}).get("ports") or []
        if len(ports) == 1 and isinstance(ports[0], dict):
            result[source["id"]] = ports[0]
    return result


def _legacy_ports(index, uids):
    ports = _fetch_ports(
        index, uids, ["id", "Post-Quantum Cryptography", "tls_supported"]
    )
    text_needed = [
        uid
        for uid, port in ports.items()
        if port.get("protocol") == "tcp"
        and any(
            script.get("id") in AUDIT_IDS
            and (
                script.get("Post-Quantum Cryptography") is None
                or script.get("tls_supported") is None
            )
            for script in port.get("scripts") or ()
            if isinstance(script, dict)
        )
    ]
    if text_needed:
        ports.update(
            _fetch_ports(
                index,
                text_needed,
                ["id", "output", "Post-Quantum Cryptography", "tls_supported"],
            )
        )
    return ports


def _open_tcp_port(summary, archived):
    """Read the open TCP port and audit from a compact or historical record."""
    if archived is not None:
        if (
            archived.get("protocol") != "tcp"
            or (archived.get("state") or {}).get("state") != "open"
        ):
            return None
        number = archived.get("portid")
        audit = port_pqc_result(archived)
    elif summary.get("protocol") == "tcp" and summary.get(
        "open", summary.get("open_tcp_port")
    ):
        number, audit = summary["port"], summary.get("pqc")
    else:
        return None
    if str(number).isascii() and str(number).isdecimal() and 1 <= int(number) <= 65535:
        return int(number), audit
    return None


def _page_metadata(client, uids):
    pipe = client.pipeline(transaction=False)
    pipe.mget(*(f"uid:{uid}" for uid in uids))
    pipe.mget(*(f"scan_port:{uid}" for uid in uids))
    pipe.smismember("engine:masscan", uids)
    pipe.smismember("nodata:true", uids)
    ips, summaries, masscan, nodata = pipe.execute()
    summaries = [json.loads(value) if value else {} for value in summaries]
    # Historical single-port Masscan and nodata TCP records have no NSE audit.
    legacy = [
        uid
        for uid, summary, mass, empty in zip(uids, summaries, masscan, nodata)
        if "pqc" not in summary
        and summary.get("protocol") in (None, "tcp")
        and not ((mass or empty) and summary.get("protocol") == "tcp")
    ]
    return zip(uids, ips, summaries), legacy


def _port_observations(client, index, uids):
    records, legacy = _page_metadata(client, uids)
    archived = _legacy_ports(index, legacy)
    observations = []
    for uid, ip, summary in records:
        port = _open_tcp_port(summary, archived.get(uid))
        if ip and port:
            number, audit = port
            try:
                address = str(ip_address(ip.strip()))
            except ValueError:
                continue
            endpoint = (number, address)
            observations.append((uid, endpoint, audit, summary.get("tags")))
    return observations, len(legacy) - len(archived)


def _add_page(counts, client, index, uids):
    observations, missing = _port_observations(client, index, uids)
    pipe = client.pipeline(transaction=False)
    for uid, _, _, tags in observations:
        if tags is None:
            # Raw fallback above admits only single-port documents.
            pipe.smembers(f"tags:{uid}")
    legacy_tags = iter(pipe.execute() if pipe.command_stack else ())
    tag_sets = [
        tags if tags is not None else next(legacy_tags)
        for _, _, _, tags in observations
    ]
    for (uid, _, _, _), tags in zip(observations, tag_sets):
        if "type:webserver" in tags:
            pipe.get(f"contributions:{uid}")
    proofs = iter(pipe.execute() if pipe.command_stack else ())
    for (_, endpoint, audit, _), tags in zip(observations, tag_sets):
        contributions = (
            json.loads(next(proofs) or "{}") if "type:webserver" in tags else {}
        )
        counts.observe(endpoint, tags, contributions, audit)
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


def refresh_snapshot(raw, index, directory, stopping, *, requested_only=False):
    """Let either trigger claim a pending request and publish one complete snapshot."""
    with file_lock(directory / REFRESH_LOCK, blocking=False):
        try:
            (directory / REFRESH_REQUEST).unlink()
        except FileNotFoundError:
            if requested_only:
                return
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
                with TemporaryDirectory(dir=directory) as work:
                    candidate = Path(work) / CACHE_FILE
                    candidate.write_text(json.dumps(snapshot), encoding="utf-8")
                    # Publication of a retag switches the active generation under this lock.
                    with file_lock(directory / "desired.lock", shared=True):
                        if (raw.get(ACTIVE) or "") == generation:
                            candidate.replace(directory / CACHE_FILE)
                return
            missing += _add_page(counts, client, index, uids)
