"""Total IP limits for interactive searches and their exports."""

from functools import partial
from itertools import chain, islice

try:
    from .search_plan import CandidatePlanner
    from .search_query import iter_criteria, tokenize_query
except ImportError:
    from search_plan import CandidatePlanner
    from search_query import iter_criteria, tokenize_query


def split_search_modifier(query, name, parse_value):
    """Remove one whole-query directive while preserving the Boolean terms."""
    prefix = f"{name}:"
    if prefix not in query.lower():
        return query, None
    tokens = tokenize_query(query)
    value = None
    depth = 0
    removed = set()
    for i, token in enumerate(tokens):
        if token.kind in {"(", ")"}:
            depth += 1 if token.kind == "(" else -1
        if token.kind != "TERM" or not token.value.lower().startswith(prefix):
            continue
        if value is not None:
            raise ValueError(f"Only one {prefix} directive is allowed")
        previous = tokens[i - 1].kind if i else None
        following = tokens[i + 1].kind if i + 1 < len(tokens) else None
        if depth or previous in {"NOT", "OR"} or following == "OR":
            raise ValueError(f"{prefix} applies to the whole search")
        if previous == "AND" and (i < 2 or tokens[i - 2].kind not in {"TERM", ")"}):
            raise ValueError("AND must follow a search term or group")
        if following == "AND" and (
            i + 2 >= len(tokens) or tokens[i + 2].kind not in {"TERM", "(", "NOT"}
        ):
            raise ValueError("AND must precede a search term or group")
        value = parse_value(token.value.partition(":")[2])
        removed.add(i)
        if previous == "AND":
            removed.add(i - 1)
        elif following == "AND":
            removed.add(i + 1)
    if value is None:
        return query, None
    return " ".join(t.raw for i, t in enumerate(tokens) if i not in removed), value


def split_result_limit(query, *, units="IPs"):
    """Remove a positive limit:N directive, preserving the existing IP default."""

    def positive_limit(raw):
        if not raw.isascii() or not raw.isdecimal() or not raw.strip("0"):
            raise ValueError(f"limit: expects a positive integer number of {units}")
        return int(raw)

    return split_search_modifier(query, "limit", positive_limit)


class LimitedIPSearch:  # pylint: disable=too-few-public-methods
    """Select the first IP rows from a timestamp window using the existing planner."""

    def __init__(  # pylint: disable=too-many-arguments
        self, indexer, criteria, bounds, *, overlap=False, diagnostics=None, excluded=()
    ):
        self.indexer = indexer
        self.start, self.end = bounds
        self.overlap = overlap
        self.excluded = excluded
        # These legacy export predicates depend on the planner's original root scope.
        legacy = overlap and any(
            field.lstrip("!").split(".")[0] == "http_headval"
            or field.endswith((".nt", ".not"))
            for group in iter_criteria(criteria)
            for field in group
        )
        range_uids = (
            indexer.get_uids_by_time_range
            if overlap
            else indexer.get_uids_by_last_seen_range
        )
        self.planner = CandidatePlanner(
            indexer,
            criteria,
            diagnostics=diagnostics,
            batch_window=partial(range_uids, *bounds),
        )
        self.unscoped = self.planner.execute() if legacy else None

    def _matching_ips(self, uids):
        """Use the same field matching and UID-to-IP mapping as unrestricted search."""
        if self.excluded:
            uids = set(uids).difference(self.excluded)
        if not uids:
            return {}
        if self.unscoped is None:
            matches = self.planner.execute_batch(uids)
        else:
            matches = self.unscoped.intersection(uids)
        return self.indexer.get_ip_from_uids(matches)

    def _in_range(self, uids, last_scores=None):
        """Check sorted-set dates, reusing already read last_seen scores if available."""
        if last_scores is not None and not self.overlap:
            return uids
        dates = self.indexer.r.pipeline(transaction=False)
        for uid in uids:
            if last_scores is None:
                dates.zscore("last_seen_index", uid)
            if self.overlap:
                dates.zscore("first_seen_index", uid)
        values = iter(dates.execute())
        eligible = set()
        for uid in uids:
            last = next(values) if last_scores is None else last_scores[uid]
            first = next(values) if self.overlap else last
            if (
                last is not None
                and first is not None
                and last >= self.start
                and first <= self.end
            ):
                eligible.add(uid)
        return eligible

    def _selected_history(self, selected):
        """Read the selected hosts' remaining report details in bounded batches."""
        rows = {ip: set(uids) for ip, uids in selected.items()}
        uids = chain.from_iterable(
            self.indexer.r.sscan_iter(f"ip:{ip}", count=256) for ip in selected
        )
        while batch := list(islice(uids, 256)):
            for ip, matches in self._matching_ips(self._in_range(batch)).items():
                if ip in rows:
                    rows[ip].update(matches)
        return {ip: sorted(matches) for ip, matches in rows.items()}

    def select(self, count, seen=(), *, additional_ips=()):
        found = self._select(count, seen)
        if not additional_ips:
            return found
        ranked = sorted(
            (ip for ip in additional_ips if ip not in seen),
            key=lambda ip: (
                -max(row["last_seen"] for row in additional_ips[ip].values()),
                ip,
            ),
        )[:count]
        missing = {ip: [] for ip in ranked if ip not in found}
        if missing:
            found.update(self._selected_history(missing))
        return found

    def _select(self, count, seen):
        """Stop after the requested rows, finishing timestamp ties in normal IP order."""
        if count <= 0:
            return {}
        found = {}
        latest = {}
        upper = "+inf" if self.overlap else self.end
        lower = self.start
        offset = 0
        size = max(32, min(count, 256))
        while True:
            entries = self.indexer.r.zrevrangebyscore(
                "last_seen_index", upper, lower, start=offset, num=size, withscores=True
            )
            if not entries:
                break
            oldest = entries[-1][1]
            scores = dict(entries)
            for ip, uids in self._matching_ips(self._in_range(scores, scores)).items():
                if ip not in seen:
                    latest.setdefault(ip, max(scores[uid] for uid in uids))
                    found.setdefault(ip, []).extend(uids)
            if len(found) >= count:
                ordered = sorted(found, key=lambda ip: (-latest[ip], ip))[:count]
                found = {ip: found[ip] for ip in ordered}
                latest = {ip: latest[ip] for ip in ordered}
                if len(entries) < size:
                    break
                lower = latest[ordered[-1]]
                if oldest < lower:
                    break
            if len(entries) < size:
                break
            # Finish equal timestamps by offset without loading an unbounded tie group.
            offset = (offset if oldest == upper else 0) + sum(
                score == oldest for _, score in entries
            )
            upper = oldest
            size = min(size * 2, 1024)
        if lower > self.start:
            return self._selected_history(found)
        return found
