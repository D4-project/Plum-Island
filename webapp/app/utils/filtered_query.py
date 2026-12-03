"""Whole-query options for scan profiles that consume historical matches."""

import ipaddress
from dataclasses import dataclass

from app.utils.report_query import validate_report_query
from app.utils.search_limit import split_result_limit, split_search_modifier


@dataclass(frozen=True)
class ScanTargetOptions:
    """The output target type and optional cap on distinct target values."""

    kind: str | None = None
    limit: int | None = None


def _target_kind(raw):
    kind = raw.lower()
    if kind not in {"fqdn", "ip", "ipv4", "ipv6"}:
        raise ValueError("target: expects fqdn, ip, ipv4 or ipv6")
    return kind


def compile_filtered_query(query, parser, *, normalize=False):
    """Validate the observation query and return its separate output options."""
    predicates, target_kind = split_search_modifier(query, "target", _target_kind)
    predicates, limit = split_result_limit(predicates, units="targets")
    normalized = validate_report_query(predicates, parser) if normalize else predicates
    criteria, valid, error = parser.parse_query(normalized, allow_since_directive=True)
    if not valid:
        raise ValueError(error)
    if target_kind is not None:
        normalized += f" target:{target_kind}"
    if limit is not None:
        normalized += f" limit:{limit}"
    return normalized, criteria, ScanTargetOptions(target_kind, limit)


def eligible_targets(targets, options):
    """Apply the output type to configured identities for one observation."""
    kind = options.kind
    if kind in {"ip", "fqdn"}:
        targets = [target for target in targets if target[1] == kind]
    elif kind is not None:
        version = int(kind[-1])
        targets = [
            (target_id, target_kind, value)
            for target_id, target_kind, value in targets
            if target_kind == "ip" and ipaddress.ip_address(value).version == version
        ]
    if options.limit is not None:
        # Observation order supplies recency and UID order. Within a capture,
        # compare normalized target values regardless of the report's name order.
        return sorted(targets, key=lambda target: (target[2], target[1]))
    return targets


def capped_candidates(candidates, limit, selected):
    """Admit new identities in order and keep later ports for admitted ones."""
    if limit is None:
        yield from candidates
        return
    for candidate in candidates:
        _, kind, value, _ports = candidate
        identity = (kind, value)
        if identity in selected or len(selected) < limit:
            selected.add(identity)
            yield candidate
