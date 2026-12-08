"""Requested-name provenance for deduplicated port captures.

Each key describes the names and domains observed together in one source.
An empty group records a scan by address. Bounds always come from the source.
"""

import json
from itertools import islice

FIELDS = ("fqdn_requested", "domain_requested")
TIMELINE = "requested_group_last_seen"


def group_key(names, domains):
    def values(items):
        return sorted(
            {
                str(item).strip().lower()
                for item in (items or ())
                if item and str(item).strip()
            }
        )

    return json.dumps(
        [values(names), values(domains)],
        separators=(",", ":"),
    )


def validated(history):
    """Validate a .time companion before an offline replacement touches data."""
    if not isinstance(history, dict):
        raise ValueError("invalid requested_history")
    for key, bounds in history.items():
        fields = json.loads(key)
        if (
            not isinstance(fields, list)
            or len(fields) != 2
            or not all(
                isinstance(group, list)
                and all(isinstance(name, str) and name for name in group)
                for group in fields
            )
            or not isinstance(bounds, list)
            or len(bounds) != 2
            or not (
                bounds == [None, None]
                or all(type(value) is int and value >= 0 for value in bounds)
                and bounds[0] <= bounds[1]
            )
        ):
            raise ValueError("invalid requested history group or dates")
    return history


def merge(*histories):
    merged = {}
    for history in histories:
        for key, (first, last) in history.items():
            previous = merged.get(key, (first, last))
            known = [value for value in (first, last, *previous) if value is not None]
            merged[key] = [min(known), max(known)] if known else [None, None]
    return merged


def observation(document, bounds):
    if "_requested_history" in document:
        return document["_requested_history"]
    first, last = bounds
    key = group_key(*(document.get(field, ()) for field in FIELDS))
    return {key: [first, last]}


def reparse_domains(history, parser):
    """Derive domain memberships under the frozen parser for every retained name."""
    updated = {}
    for key, bounds in history.items():
        names, _ = json.loads(key)
        domains = {fields["domain"] for name in names if (fields := parser(name))}
        new_key = group_key(names, domains)
        updated.update(
            merge({new_key: updated.get(new_key, bounds)}, {new_key: bounds})
        )
    return updated


def members(history):
    fields = [set(), set()]
    for key in history:
        for values, group in zip(fields, json.loads(key)):
            values.update(group)
    return dict(zip(FIELDS, map(sorted, fields)))


def project(history, name):
    """Bounds of all groups actually containing this name, or direct IP only."""
    bounds = []
    for key, interval in history.items():
        names, _ = json.loads(key)
        if (name in names) if name else not names:
            bounds.append(interval)
    if bounds:
        known = [
            value for interval in bounds for value in interval if value is not None
        ]
        return {
            "first_seen": min(known, default=None),
            "last_seen": max(known, default=None),
        }
    return None


def read_histories(client, uids):
    result = {}
    uids = iter(uids)
    while batch := list(islice(uids, 256)):
        pipe = client.pipeline(transaction=False)
        for uid in batch:
            pipe.get(f"requested_history:{uid}")
        result.update(
            (uid, json.loads(value))
            for uid, value in zip(batch, pipe.execute())
            if value
        )
    return result


def names_in_window(history, start, end, overlap=False):
    matching = {
        k: v
        for k, v in history.items()
        if v[1] is not None and v[1] >= start and (v[0] if overlap else v[1]) <= end
    }
    return members(matching)["fqdn_requested"]


def source_names(body):
    return {
        str(entry.get("name") or "").strip().lower()
        for entry in body.get("hostnames") or ()
        if isinstance(entry, dict) and str(entry.get("type")).lower() == "user"
    }


def queue_history(pipe, uid, history, global_bounds):
    if not history:
        return
    pipe.set(f"requested_history:{uid}", json.dumps(history, separators=(",", ":")))
    # Single-group UIDs already have a last_seen_index entry. Only shared
    # captures need a second chronological lookup for their earlier groups.
    if len(history) > 1 or tuple(next(iter(history.values()))) != global_bounds:
        scores = {
            f"{uid}|{key}": last
            for key, (_, last) in history.items()
            if last is not None
        }
        # A legacy UID may have a global date belonging to an unknown group.
        # Mark that score so date-scoped readers can discard false matches.
        if global_bounds[1] is not None:
            scores[f"{uid}|"] = global_bounds[1]
        if scores:
            pipe.zadd(TIMELINE, scores)


def source_matches(document, hostname):
    names = source_names(document.get("body") or {})
    return hostname in names if hostname else not names


def scoped_body(body, hostname):
    """Present retained port evidence under the selected requested identity."""
    entries = [
        item
        for item in body.get("hostnames") or ()
        if isinstance(item, dict) and str(item.get("type")).lower() != "user"
    ]
    names = source_names(body)
    if hostname not in names if hostname else bool(names):
        entries = []
        body = {
            key: value
            for key, value in body.items()
            if key not in {"starttime", "endtime"}
        }
    if hostname:
        entries.append({"type": "user", "name": hostname})
    return dict(body, hostnames=entries)
