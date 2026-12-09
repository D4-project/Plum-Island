"""Nightly, port-scoped detection statistics. HTTP readers only open the snapshot."""

from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from ipaddress import ip_address
from itertools import chain, islice
import json
import math
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import time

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
WEB_COLORS = (
    "#74adab",
    "#8ba6d1",
    "#d4ac80",
    "#a297ca",
    "#86b692",
    "#d696a3",
    "#c8bc6f",
    "#7193aa",
    "#be89af",
    "#b38570",
)
NEUTRAL = "#98a4b0"
CHART_TAGS = ("proto:http", "type:webserver", "proto:tls", "proto:pqc_ready")
WEBMAIL_TAG = "type:webmail"
WEB_TAGS = frozenset({"proto:http", "type:webserver"})
WEBMAIL_LABELS = {
    "owa": "OWA",
    "outlook": "OWA",
    "roundcube": "Roundcube",
    "snappymail": "SnappyMail",
    "rainloop": "RainLoop",
    "squirrelmail": "SquirrelMail",
    "kopano-webapp": "Kopano WebApp",
    "kerio-connect-webmail": "Kerio Connect Webmail",
    "grommunio-web": "grommunio Web",
    "tine": "Tine",
    "afterlogic-webmail-lite": "Afterlogic WebMail Lite",
    "mdaemon-webmail": "MDaemon",
}
NON_PQC_LABEL = "Non PQC Ciphers"
PQC_READY_LABEL = "PQC Ciphers ready"
LEGACY_TLS_LABELS = {"TLS only": NON_PQC_LABEL, "PQC ready": PQC_READY_LABEL}


def read_snapshot(directory, filename=CACHE_FILE):
    """Read a published statistics snapshot, including after a restart."""
    try:
        with (directory / filename).open(encoding="utf-8") as handle:
            snapshot = json.load(handle)
    except FileNotFoundError:
        return None
    if filename == CACHE_FILE:
        for key in ("web", "webmail"):
            if key in snapshot:
                _format_product_chart(snapshot[key])
        for row in snapshot["tls"]["slices"]:
            row["label"] = LEGACY_TLS_LABELS.get(row["label"], row["label"])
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


def _format_product_chart(chart):
    """Omit empty Other buckets and keep product labels short and distinct."""
    limit = 25
    slices = chart["slices"] = [
        row for row in chart["slices"] if row["label"] != "Other" or row["count"] != 0
    ]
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


def _products(tags):
    return {tag[8:] for tag in tags if tag.startswith("product:")}


def _webmail_candidate_tags(rules):
    """Find indexed type and product tags that identify possible webmail."""
    return sorted({WEBMAIL_TAG} | {
        tag
        for rule in rules.values()
        for tag in rule["tags"]
        if tag.startswith("product:") and "webmail" in tag.lower()
    })


def _webmail_label(product):
    """Merge fingerprint variants belonging to the same webmail family."""
    if re.fullmatch(r"roundcube-webmail(?:-[0-9].*)?", product):
        return "Roundcube"
    if product.startswith("horde-") and "webmail" in product:
        return "Horde"
    return WEBMAIL_LABELS.get(product, product)


class DetectionCounts:
    """Consume newest first. A less informative scan can establish membership only."""

    def __init__(self, rules):
        self.web = {}
        self.webmail = {}
        self.tls = {}
        self.web_products = {}
        self.webmail_products = {}
        other_products = set()
        non_webmail_products = set()
        for rule_id, rule in rules.items():
            tags = set(rule["tags"])
            products = _products(tags)
            if "type:webserver" in tags:
                self.web_products[rule_id] = products
            elif any(tag.startswith("type:") for tag in tags):
                other_products.update(products)
            if "type:webmail" in tags or any(
                "webmail" in name for name in products
            ):
                self.webmail_products[rule_id] = products
            elif any(tag.startswith("type:") for tag in tags):
                non_webmail_products.update(products)
        self.unambiguous = set().union(*self.web_products.values()) - other_products
        self.webmail_unambiguous = (
            set().union(*self.webmail_products.values()) - non_webmail_products
        )

    @staticmethod
    def _products_for_observation(tags, contributions, type_tag, rule_products, unambiguous):
        """Attribute product tags to rules that identified this port's type."""
        if not contributions:
            return _products(tags) & unambiguous
        products = set()
        for rule_id, emitted in contributions.items():
            observed = _products(emitted)
            if type_tag in emitted:
                products.update(observed)
            elif rule_id in rule_products:
                products.update(observed & rule_products[rule_id])
            elif not any(tag.startswith("type:") for tag in emitted):
                products.update(observed & unambiguous)
        return products

    def observe(self, endpoint, tags, contributions, charts=("web", "webmail", "tls")):
        """Keep newest identified products and whether the port ever had PQC."""
        if (
            "web" in charts
            and not WEB_TAGS.isdisjoint(tags)
            and self.web.setdefault(endpoint, None) is None
        ):
            products = self._products_for_observation(
                tags, contributions, "type:webserver", self.web_products,
                self.unambiguous,
            )
            if products:
                self.web[endpoint] = (
                    next(iter(products)) if len(products) == 1 else "Other"
                )
        if (
            "webmail" in charts
            and WEBMAIL_TAG in tags
            and self.webmail.setdefault(endpoint, None) is None
        ):
            products = self._products_for_observation(
                tags, contributions, "type:webmail", self.webmail_products,
                self.webmail_unambiguous,
            )
            if products:
                families = {_webmail_label(name) for name in products}
                self.webmail[endpoint] = (
                    next(iter(families)) if len(families) == 1 else "Other"
                )
        if "tls" not in charts:
            return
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
        _format_product_chart(web_chart)
        webmail_counts = Counter(self.webmail.values())
        webmail_products = sorted(
            (name for name in webmail_counts if name not in (None, "Other")),
            key=lambda name: (-webmail_counts[name], name),
        )[: len(WEB_COLORS)]
        webmail = [
            (name, webmail_counts[name], color)
            for name, color in zip(webmail_products, WEB_COLORS)
        ]
        webmail.append(
            ("Other", len(self.webmail) - sum(count for _, count, _ in webmail), NEUTRAL)
        )
        webmail_chart = _chart(webmail)
        _format_product_chart(webmail_chart)
        pqc_ready = sum(self.tls.values())
        return {
            "start": _utc(end - WINDOW),
            "end": _utc(end),
            "published": _utc(time.time()),
            "web": web_chart,
            "webmail": webmail_chart,
            "tls": _chart(
                [
                    (NON_PQC_LABEL, len(self.tls) - pqc_ready, NEUTRAL),
                    (PQC_READY_LABEL, pqc_ready, "#74adab"),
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


def _product_contributions(counts, client, matches, observations, webmail_only):
    """Fetch product evidence only for still unidentified HTTP endpoints."""
    product_uids = [
        uid
        for uid, endpoint, _ in observations
        if (
            counts.webmail.get(endpoint) is None
            if webmail_only
            else not WEB_TAGS.isdisjoint(matches[uid])
            and counts.web.get(endpoint) is None
        )
    ]
    if not product_uids:
        return {}
    pipe = client.pipeline(transaction=False)
    pipe.mget(*(f"contributions:{uid}" for uid in product_uids))
    contributions = {
        uid: json.loads(raw) if raw else {}
        for uid, raw in zip(product_uids, pipe.execute()[0])
    }
    # Older observations may have only UID tags, or an incomplete port summary.
    unambiguous = (
        counts.webmail_unambiguous if webmail_only else counts.unambiguous
    )
    legacy = [
        uid for uid in product_uids
        if not contributions[uid] and unambiguous
    ]
    if legacy:
        pipe = client.pipeline(transaction=False)
        for uid in legacy:
            pipe.smembers(f"tags:{uid}")
        for uid, indexed_tags in zip(legacy, pipe.execute()):
            matches[uid].update(
                tag for tag in indexed_tags if tag.startswith("product:")
            )
    return contributions


def _add_page(counts, client, uids, *, webmail_only=False):
    matches = (
        {uid: {WEBMAIL_TAG} for uid in uids}
        if webmail_only else _matching_tags(client, uids)
    )
    if not matches:
        return 0
    observations, missing = _tagged_endpoints(
        client, [uid for uid in uids if uid in matches]
    )
    contributions = _product_contributions(
        counts, client, matches, observations, webmail_only
    )

    for uid, endpoint, port_tags in observations:
        tags = matches[uid]
        if uid in contributions and not contributions[uid] and port_tags:
            tags.update(tag for tag in port_tags if tag.startswith("product:"))
        counts.observe(
            endpoint, tags, contributions.get(uid, {}),
            charts=("webmail",) if webmail_only else ("web", "tls"),
        )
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


def _webmail_history(client, end, tags, busy, aborted):
    """Prefilter webmail UIDs by indexed tag and 30-day observation time."""
    candidates = []
    seen_uids = set()
    tagged = chain.from_iterable(
        client.sscan_iter(f"tag:{tag}", count=BATCH) for tag in tags
    )
    while not aborted():
        if busy():
            time.sleep(1)
            continue
        uids = list(islice(tagged, BATCH))
        if not uids:
            break
        uids = [uid for uid in uids if uid not in seen_uids]
        seen_uids.update(uids)
        if not uids:
            continue
        pipe = client.pipeline(transaction=False)
        for uid in uids:
            pipe.zscore("last_seen_index", uid)
        for uid, seen in zip(uids, pipe.execute()):
            if seen is not None and end - WINDOW <= seen <= end:
                candidates.append((uid, seen))
    candidates.sort(key=lambda item: (-item[1], item[0]))
    return [uid for uid, _ in candidates]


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
    # Live ingestion may already use newly committed rules during a historical retag.
    catalogue = read_json(raw, "desired") or read_json(raw, "published") or {}
    rules = catalogue.get("rules", {})
    counts = DetectionCounts(rules)
    client = GenerationClient(raw, generation)
    missing = 0
    webmail_uids = _webmail_history(
        client, end, _webmail_candidate_tags(rules),
        lambda: _foreground_busy(raw),
        lambda: stopping() or (raw.get(ACTIVE) or "") != generation,
    )
    if stopping() or (raw.get(ACTIVE) or "") != generation:
        return
    for offset in range(0, len(webmail_uids), BATCH):
        if stopping() or (raw.get(ACTIVE) or "") != generation:
            return
        while _foreground_busy(raw):
            if stopping() or (raw.get(ACTIVE) or "") != generation:
                return
            time.sleep(1)
        missing += _add_page(
            counts, client, webmail_uids[offset : offset + BATCH],
            webmail_only=True,
        )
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
