"""Request-local read-only candidate planning using existing index cardinalities."""

from collections import Counter
import ipaddress
from itertools import chain, islice
import time

try:
    from .index_generations import GenerationClient
    from .search_query import Expression, combine, query_expression
except ImportError:
    from index_generations import GenerationClient
    from search_query import Expression, combine, query_expression


def _junction(kind, children):
    """Flatten associative operations and eliminate repeated operands."""
    result = []
    seen = set()
    for child in children:
        candidates = child.children if child.kind == kind else (child,)
        for candidate in candidates:
            if candidate not in seen:
                result.append(candidate)
                seen.add(candidate)
    return combine(kind, result)


def _group_plan(fields, scoped_membership):
    """Preserve IP/net union and the order-sensitive legacy header fallback."""
    positive = tuple(
        (field, values) for field, values in fields if not field.startswith("!")
    )
    negative = [
        Expression("not", (Expression("term", fields=((field[1:], (value,)),)),))
        for field, values in fields
        if field.startswith("!")
        for value in values
    ]
    if not scoped_membership and any(
        field.split(".")[0] == "http_headval" for field, _ in positive
    ):
        positives = [Expression("legacy", fields=positive)] if positive else []
    else:
        networks = []
        positives = []
        for field, values in positive:
            target = networks if field in {"ip", "net"} else positives
            target.extend(
                Expression("term", fields=((field, (value,)),)) for value in values
            )
        if networks:
            positives.append(_junction("any", networks))
    return _junction("all", positives + negative)


def build_plan(query, scoped_membership=False, *, factor=True):
    """Factor common conjunctions without ever expanding into a Cartesian product."""
    node = query_expression(query)
    if node.kind == "criteria":
        fields = tuple(
            (field.lower(), tuple(str(v).lower() for v in values))
            for field, values in node.fields
        )
        return _group_plan(fields, scoped_membership)
    node = _junction(
        node.kind,
        [
            build_plan(child, scoped_membership, factor=factor)
            for child in node.children
        ],
    )
    if not factor or node.kind != "any" or len(node.children) < 2:
        return node
    branches = [
        child.children if child.kind == "all" else (child,) for child in node.children
    ]
    common_set = set(branches[0]).intersection(
        *(set(branch) for branch in branches[1:])
    )
    common = [child for child in branches[0] if child in common_set]
    if not common:
        return node
    if any(all(child in common_set for child in branch) for branch in branches):
        return _junction("all", common)
    remaining = [
        _junction("all", [child for child in branch if child not in common_set])
        for branch in branches
    ]
    return _junction("all", common + [_junction("any", remaining)])


def _leaves(node):
    if node.kind in {"term", "legacy"}:
        yield node
    else:
        for child in node.children:
            yield from _leaves(child)


def _counter_key(node):
    """Known exact cardinality, or a parent-network upper bound; never scan to count."""
    if node.kind != "term":
        return None
    field, (value,) = node.fields[0]
    if field == "engine" and value == "nmap":
        # No physical Nmap set exists: a missing key must never imply no matches.
        return None
    if "." in field or field == "lastptr":
        return None
    if field == "net":
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if network.prefixlen < 16:
            return None
        if network.prefixlen > 24:
            network = network.supernet(new_prefix=24)
        value = network.with_prefixlen
    return f"{field}:{value}"


def _bounded(node):
    if node.kind == "not":
        return False
    if node.kind in {"term", "legacy"}:
        return True
    bounds = [_bounded(child) for child in node.children]
    return any(bounds) if node.kind == "all" else bool(bounds) and all(bounds)


class CandidatePlanner:  # pylint: disable=too-many-instance-attributes
    """One execution scope, no persistent statistics or cross-request result cache."""

    def __init__(  # pylint: disable=too-many-arguments
        self, indexer, query, scope=None, diagnostics=None, *, batch_window=None
    ):
        self.indexer = indexer
        self.scope = None if scope is None else set(scope)
        self.diagnostics = diagnostics
        started = time.perf_counter()
        self.plan = build_plan(query)
        self.uses = Counter(_leaves(self.plan))
        self.labels = {
            node: f"p{position}" for position, node in enumerate(self.uses, 1)
        }
        self.counts = {}
        self.cache = {}
        self.batch_prefixes = None
        self.batch_window = batch_window
        self.hostname_matches = {}
        self.estimates = {}
        self.events = []
        self._read_counts()
        self.estimate(self.plan)
        self.planning_ms = (time.perf_counter() - started) * 1000

    def _read_counts(self):
        if self.scope == set():
            return
        keys = list(
            dict.fromkeys(key for node in self.uses if (key := _counter_key(node)))
        )
        if len(keys) == 1:
            self.counts[keys[0]] = self.indexer.r.scard(keys[0])
        elif keys:
            pipe = self.indexer.r.pipeline(transaction=False)
            for key in keys:
                pipe.scard(key)
            self.counts.update(zip(keys, pipe.execute()))

    def estimate(self, node):
        """Estimate upper bounds only; they select order, never prove a match."""
        if node in self.estimates:
            return self.estimates[node]
        if node.kind in {"term", "legacy"}:
            value = self.counts.get(_counter_key(node))
        elif node.kind == "not":
            value = None
        else:
            values = [self.estimate(child) for child in node.children]
            known = [value for value in values if value is not None]
            if node.kind == "all":
                value = min(known) if known else None
            else:
                value = sum(known) if len(known) == len(values) else None
        self.estimates[node] = value
        return value

    def _order(self, node, scope):
        def rank(child):
            estimate = self.estimate(child)
            scoped = (
                min(estimate, len(scope))
                if estimate is not None and scope is not None
                else estimate
            )
            return (
                not _bounded(child),
                estimate is None,
                scoped if scoped is not None else float("inf"),
                estimate if estimate is not None else float("inf"),
            )

        return sorted(node.children, key=rank)

    def _term_matches(self, node, scope):
        """Read a single predicate using the storage semantics for its field."""
        field, (value,) = node.fields[0]
        base, _, modifier = field.partition(".")
        if field == "engine":
            result = self.indexer.get_engine_uids(value, scope)
        elif base in {"ptr", "lastptr"}:
            result = self.indexer.get_ptr_uids(field, value, scope)
        elif field == "net":
            # Reused predicates need a root-scope cache; other CIDRs can
            # filter IP mappings inside the already narrowed candidates.
            network_scope = self.scope if self.uses[node] > 1 else scope
            # Preserve indexed-mask resolution and final IP checks.
            # pylint: disable-next=protected-access
            result = self.indexer._get_uids_for_net_value(value, network_scope)
        elif (
            self.batch_prefixes is not None
            and self.batch_window is not None
            and base == "fqdn_requested"
            and modifier in {"lk", "like"}
        ):
            result = self._batch_requested_names(value, scope)
        elif (
            self.batch_prefixes is not None
            and base != "http_headval"
            and modifier in {"", "bg", "begin"}
        ):
            result = self._batch_members(f"{base}:{value}", modifier)
        elif "." not in field and field != "http_headval":
            result = set(self.indexer.r.smembers(f"{field}:{value}"))
        elif scope is None:
            result = set(self.indexer.get_uids_by_criteria(node.criteria()))
        else:
            result = set(
                self.indexer.get_uids_by_criteria_scoped(node.criteria(), scope)
            )
        return result

    def _leaf(self, node, scope):
        cached = node in self.cache
        if cached:
            result = self.cache[node]
        elif node.kind == "legacy":
            # Original root scope is deliberate: the unscoped header fallback
            # is not equivalent to calling the scoped matcher after reordering.
            if self.scope is None:
                result = set(self.indexer.get_uids_by_criteria(node.criteria()))
            else:
                result = set(
                    self.indexer.get_uids_by_criteria_scoped(
                        node.criteria(), self.scope
                    )
                )
        else:
            result = self._term_matches(node, scope)
            # Cache only repeated direct predicates, scoped to this execution's
            # root, never a narrower branch whose omissions would poison reuse.
            if self.uses[node] > 1 and _counter_key(node) is not None:
                if self.scope is not None:
                    result = result.intersection(self.scope)
                self.cache[node] = result
        result = result.intersection(scope) if scope is not None else set(result)
        if self.diagnostics is not None:
            self.events.append(
                {
                    "predicate": self.labels[node],
                    "estimate": self.estimate(node),
                    "input_uids": None if scope is None else len(scope),
                    "matched_uids": len(result),
                    "cached": cached,
                    "legacy": node.kind == "legacy",
                }
            )
        return result

    def _evaluate(self, node, scope):
        if scope is not None and not scope:
            return set()
        if node.kind in {"term", "legacy"}:
            return self._leaf(node, scope)
        if node.kind == "not":
            if scope is None:
                raise ValueError("An exclusion requires positive candidates")
            return scope.difference(self._evaluate(node.children[0], scope))
        if node.kind == "any":
            result = set()
            for child in node.children:
                result.update(self._evaluate(child, scope))
            return result
        result = scope
        for child in self._order(node, scope):
            result = self._evaluate(child, result)
            if not result:
                break
        return set(result or [])

    def _prefix_keys(self, prefix):
        """Cache small catalogues and stream wider prefixes without retaining them."""
        if prefix in self.batch_prefixes:
            return self.batch_prefixes[prefix]
        # Use the same literal-prefix escaping as an unrestricted lookup.
        # pylint: disable-next=protected-access
        pattern = self.indexer._escape_redis_glob(prefix) + "*"
        keys = (
            key
            for key in self.indexer.r.scan_iter(match=pattern)
            if key.startswith(prefix)
        )
        first = tuple(islice(keys, 129))
        if len(first) > 128:
            return chain(first, keys)
        self.batch_prefixes[prefix] = first
        return first

    def _batch_members(self, key, modifier):
        """Probe forward indexes only for the current batch, including legacy data."""
        if not modifier and self.counts.get(key, 0) <= len(self.scope):
            return set(self.indexer.r.smembers(key))
        keys = iter(self._prefix_keys(key)) if modifier else iter((key,))
        candidates = tuple(self.scope)
        matched = set()
        while group := list(islice(keys, 16)):
            pipe = self.indexer.r.pipeline(transaction=False)
            for name in group:
                pipe.smismember(name, candidates)
            for flags in pipe.execute():
                matched.update(
                    uid for uid, present in zip(candidates, flags) if present
                )
            if len(matched) == len(candidates):
                break
        return matched

    def _batch_requested_names(self, needle, scope):
        """Probe per-UID names. Legacy rows need at most one catalogue pass per needle."""
        if needle not in self.hostname_matches:
            candidates = iter(scope)
            matched = set()
            while batch := list(
                islice(candidates, self.indexer.SCOPED_SUBSTRING_LIMIT)
            ):
                # The per-UID read verifies coverage and forward membership.
                # pylint: disable-next=protected-access
                hits = self.indexer._match_small_substring_scope(
                    "fqdn_requested", needle, batch
                )
                if hits is None:
                    self.hostname_matches[needle] = self._window_requested_names(needle)
                    break
                matched.update(hits)
            else:
                return matched
        return self.hostname_matches[needle].intersection(scope)

    def _window_requested_names(self, needle):
        """Read forward-only legacy entries in batches, retaining only this window's UIDs."""
        client = self.indexer.r
        window = self.batch_window()

        def contains(key):
            return needle in key.partition(":")[2]

        if isinstance(client, GenerationClient):
            keys = client.scan_iter(match="fqdn_requested:*", predicate=contains)
        else:
            keys = filter(contains, client.scan_iter(match="fqdn_requested:*"))
        matched = set()
        while names := list(islice(keys, 32)):
            pipe = client.pipeline(transaction=False)
            for key in names:
                pipe.smembers(key)
            for uids in pipe.execute():
                matched.update(window.intersection(uids))
            if len(matched) == len(window):
                break
        return matched

    def execute_batch(self, uids):
        """Reuse the plan and small prefix catalogues across bounded UID batches."""
        if self.batch_prefixes is None:
            self.batch_prefixes = {}
        self.scope = set(uids)
        self.cache.clear()
        self.events = []
        return self.execute()

    def execute(self):
        """Return matching UIDs and opt-in anonymous plan diagnostics."""
        result = self._evaluate(self.plan, self.scope)
        if self.diagnostics is not None:
            self.diagnostics.planner = {
                "planning_ms": self.planning_ms,
                "root_estimate": self.estimate(self.plan),
                "counter_keys": len(self.counts),
                "predicates": [
                    {
                        "id": label,
                        "fields": [field for field, _ in node.fields],
                        "estimate": self.estimate(node),
                    }
                    for node, label in self.labels.items()
                ],
                "steps": self.events,
            }
        return result
