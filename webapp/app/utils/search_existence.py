"""Bounded existence checks over indexed historical observations."""

from itertools import islice
import heapq
import json
import ipaddress
import time

import idna

try:
    from . import requested_history
    from .search_plan import build_plan
    from .ptr_index import read_latest_ptrs
except ImportError:
    import requested_history
    from search_plan import build_plan
    from ptr_index import read_latest_ptrs

BATCH_SIZE = 64


def _seed_keys(node):
    """Choose exact index sets that cover every possible match, when available."""
    if node.kind == "term":
        field, (value,) = node.fields[0]
        if (
            "." in field
            or field in {"net", "lastptr"}
            or (field == "engine" and value == "nmap")
        ):
            return ()
        return (f"{field}:{value}",)
    if node.kind == "not":
        return ()
    seeds = [_seed_keys(child) for child in node.children]
    if node.kind == "all":
        best = min((keys for keys in seeds if keys), key=len, default=())
        if best and all(key.startswith("port:") for key in best):
            # A common port can cover millions of observations. Probe exact
            # requested names first when they bound every matching branch.
            names = (
                keys
                for keys in seeds
                if keys and all(key.startswith("fqdn_requested:") for key in keys)
            )
            best = min(names, key=len, default=best)
        return best
    if all(seeds):
        return tuple(dict.fromkeys(key for keys in seeds for key in keys))
    return ()


def _candidate_batches(client, keys, check_deadline):
    for key in keys:
        cursor = 0
        while True:
            check_deadline()
            cursor, uids = client.sscan(key, cursor=cursor, count=BATCH_SIZE)
            entries = iter(uids)
            while batch := list(islice(entries, BATCH_SIZE)):
                yield batch
            if not cursor:
                break


def plan_terms(node):
    """Yield the indexed predicates used by this plan."""
    if node.kind == "term":
        yield node
    for child in node.children:
        yield from plan_terms(child)


def _matches(node, matches):
    if node.kind == "term":
        return matches[node]
    if node.kind == "not":
        return not _matches(node.children[0], matches)
    combine = all if node.kind == "all" else any
    return combine(_matches(child, matches) for child in node.children)


def _evaluate_term(indexer, pipe, term, uid, ip, latest_ptrs):
    """Queue the index read and return how to interpret its response."""
    field, (value,) = term.fields[0]
    base, _, modifier = field.partition(".")
    if base == "net":
        network = ipaddress.ip_network(value, strict=False)
        return False, lambda _response: ip in network
    if field == "engine" and value not in {"nmap", "masscan"}:
        return False, lambda _response: False
    if base == "lastptr":
        return False, lambda _response: any(
            indexer.ptr_value_matches(name, value, modifier)
            for name in latest_ptrs.get(str(ip), ())
        )
    if not modifier:
        key = "engine:masscan" if field == "engine" else f"{field}:{value}"
        pipe.sismember(key, uid)
        return True, (
            (lambda present: not present)
            if field == "engine" and value == "nmap"
            else bool
        )
    if modifier in {"not", "nt"}:
        # Search Scans' time-scoped matcher has no matches for these modifiers.
        return False, lambda _response: False

    if base == "ptr":
        pipe.hgetall(f"ptr_seen:{uid}")
    else:
        pipe.smembers(f"{base}s:{uid}")

    def match_value(values):
        # pylint: disable=protected-access
        if base == "http_headval":
            header, _, expected = value.partition(":")
            prefix = header.strip() + ":"
            return any(
                indexed.startswith(prefix)
                and indexer._modifier_matches(
                    indexed[len(prefix) :], expected.strip(), modifier
                )
                for indexed in values
            )
        return any(
            indexer._modifier_matches(indexed, value, modifier) for indexed in values
        )

    return True, match_value


def evaluate_observation_batch(indexer, terms, candidates):
    """Evaluate each predicate once per observation in one bounded pipeline."""
    latest = (
        read_latest_ptrs(indexer.r, (str(ip) for _, ip in candidates))
        if any(term.fields[0][0].partition(".")[0] == "lastptr" for term in terms)
        else {}
    )
    pipe = indexer.r.pipeline(transaction=False)
    checks = [
        [_evaluate_term(indexer, pipe, term, uid, ip, latest) for term in terms]
        for uid, ip in candidates
    ]
    responses = iter(pipe.execute())
    for (uid, ip), per_observation in zip(candidates, checks):
        matches = {
            term: check(next(responses, None) if reads_index else None)
            for term, (reads_index, check) in zip(terms, per_observation)
        }
        yield uid, ip, matches


def name_term(term):
    return term.fields[0][0].partition(".")[0] in requested_history.FIELDS


def _name_matches(indexer, term, names, domains):
    field, (value,) = term.fields[0]
    base, _, modifier = field.partition(".")
    values = names if base == "fqdn_requested" else domains
    return any(indexer.ptr_value_matches(item, value, modifier) for item in values)


def group_matches(indexer, plan, predicates, key):
    """Replace only requested-name predicates with this observation's evidence."""
    names, domains = json.loads(key)
    matches = predicates.copy()
    for term in predicates:
        if name_term(term):
            matches[term] = _name_matches(indexer, term, names, domains)
    return matches if _matches(plan, matches) else None


def _supporting_terms(node, predicates, positive=True):
    """Requested-name terms that contributed positive evidence to a matched branch."""
    if _matches(node, predicates) != positive:
        return
    if node.kind == "term":
        if positive and name_term(node):
            yield node
    elif node.kind == "not":
        yield from _supporting_terms(node.children[0], predicates, not positive)
    else:
        for child in node.children:
            yield from _supporting_terms(child, predicates, positive)


def _domains_for_name(name, domains):
    """Compare original user names with the ASCII domains emitted by the parser."""
    canonical = name.rstrip(".").lower()
    if not canonical.isascii():
        try:
            canonical = idna.encode(canonical, uts46=True, std3_rules=True).decode()
        except idna.IDNAError:
            return []
    return [d for d in domains if canonical == d or canonical.endswith("." + d)]


class GroupEvidence(dict):
    """Predicate results and the exact names returned together by the scanner."""

    def __init__(self, predicates, key, indexer, plan):
        super().__init__(predicates)
        self.names, self.domains = json.loads(key)
        if len(self.names) <= 1:
            self.target_names = self.names
            return
        subsets = []
        contributors = []
        terms = tuple(_supporting_terms(plan, predicates))
        for name in self.names:
            domains = _domains_for_name(name, self.domains)
            if any(_name_matches(indexer, term, [name], domains) for term in terms):
                contributors.append(name)
            if (
                group_matches(
                    indexer,
                    plan,
                    predicates,
                    requested_history.group_key([name], domains),
                )
                is not None
            ):
                subsets.append(name)
        # A conjunction can require more than one name from this very report.
        self.target_names = subsets or contributors


def _records(client, key, start, upper, check):
    offset = 0
    while True:
        check()
        entries = client.zrevrangebyscore(
            key, upper, start, start=offset, num=BATCH_SIZE, withscores=True
        )
        for member, score in entries:
            yield -score, key, member
        if len(entries) < BATCH_SIZE:
            return
        score = entries[-1][1]
        offset = (offset if score == upper else 0) + sum(
            stamp == score for _, stamp in entries
        )
        upper = score


def _chronology(client, start, end, resume, check):
    upper, offset = resume or (end, 0)
    # Within a tie the index name orders the two streams. Redis provides a
    # stable descending member order inside each stream.
    streams = (
        _records(client, key, start, upper, check)
        for key in ("last_seen_index", requested_history.TIMELINE)
    )
    entries = heapq.merge(*streams, key=lambda row: row[:2])
    skipped = 0
    while chunk := list(islice(entries, BATCH_SIZE)):
        page = []
        for negative, key, member in chunk:
            score = -negative
            if resume and score == resume[0] and skipped < resume[1]:
                skipped += 1
                continue
            offset = offset + 1 if score == upper else 1
            upper = score
            uid, _, group = member.partition("|")
            page.append((uid, group if key == requested_history.TIMELINE else None))
        if page:
            yield page, (upper, offset)


def _matches_page(indexer, plan, entries, start, end, *, chronological):
    terms = tuple(dict.fromkeys(plan_terms(plan)))
    uids = list(dict.fromkeys(uid for uid, _ in entries))
    pipe = indexer.r.pipeline(transaction=False)
    for uid in uids:
        pipe.get(f"uid:{uid}")
        pipe.zscore("last_seen_index", uid)
        pipe.get(f"requested_history:{uid}")
    values = iter(pipe.execute())
    groups = {}
    candidates = []
    for uid in uids:
        ip, last, stored = next(values), next(values), next(values)
        if not ip:
            continue
        history = json.loads(stored) if stored else {}
        if history:
            keys = {
                key
                for key, (_, stamp) in history.items()
                if stamp is not None and start <= stamp <= end
            }
            if chronological:
                indexed = {group for entry, group in entries if entry == uid}
                if len(history) == 1 and next(iter(history.values()))[1] == last:
                    if None not in indexed:
                        continue
                else:
                    keys.intersection_update(indexed)
            if not keys:
                continue
            groups[uid] = sorted(keys)
        elif last is None or not start <= last <= end:
            continue
        try:
            candidates.append((uid, ipaddress.ip_address(ip)))
        except ValueError:
            continue
    if not candidates:
        return
    for uid, ip, predicates in evaluate_observation_batch(indexer, terms, candidates):
        if uid not in groups:
            if _matches(plan, predicates):
                yield uid, ip, predicates
            continue
        for key in groups[uid]:
            matches = group_matches(indexer, plan, predicates, key)
            if matches is not None:
                yield uid, ip, GroupEvidence(matches, key, indexer, plan)


def _deadline(timeout):
    until = time.monotonic() + timeout if timeout is not None else None

    def check():
        if until is not None and time.monotonic() >= until:
            raise TimeoutError("Search filter verification timed out.")

    return check


def chronological_observation_batches(
    indexer, query, start, end, timeout=None, *, resume=None
):
    check = _deadline(timeout)
    plan = build_plan(query, scoped_membership=True, factor=False)
    for entries, cursor in _chronology(indexer.r, start, end, resume, check):
        yield plan, list(
            _matches_page(indexer, plan, entries, start, end, chronological=True)
        ), cursor, len(entries)


def observation_batches(indexer, query, start, end, timeout=10, *, progress=None):
    check = _deadline(timeout)
    plan = build_plan(query, scoped_membership=True, factor=False)
    seeds = _seed_keys(plan)
    if not seeds:
        for _, matches, _, size in chronological_observation_batches(
            indexer, query, start, end, timeout
        ):
            if progress:
                progress(size)
            if matches:
                yield plan, matches
        return
    for uids in _candidate_batches(indexer.r, seeds, check):
        check()
        entries = [(uid, None) for uid in uids]
        if progress:
            progress(len(entries))
        matches = list(
            _matches_page(indexer, plan, entries, start, end, chronological=False)
        )
        if matches:
            yield plan, matches


def matching_observations(indexer, query, start, end, timeout=10):
    """Stream matching UIDs without materializing the result set."""
    for _plan, matches in observation_batches(indexer, query, start, end, timeout):
        for uid, _ip, _predicates in matches:
            yield uid


def has_observation(indexer, query, start, end, timeout=10):
    """Stop on the first match without counting or sorting search results."""
    return (
        next(matching_observations(indexer, query, start, end, timeout), None)
        is not None
    )
