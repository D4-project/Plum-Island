"""Request-local read-only candidate planning using existing index cardinalities."""

from collections import Counter
import ipaddress
from itertools import chain, islice
import time

try:
    from .search_postings import posting_matches, probe_members
    from .search_query import Expression, combine, query_expression
except ImportError:
    from search_postings import posting_matches, probe_members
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
        self.batch_catalogues = None
        self.batch_window = batch_window
        self.hostname_matches = {}
        self.estimates = {}
        self.events = []
        self.batch_costs = {}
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
                # A literal prefix has a seekable key range. A substring may
                # otherwise visit the entire catalogue before scope reduction.
                child.kind == "term" and child.fields[0][0].endswith((".lk", ".like")),
            )

        return sorted(node.children, key=rank)

    def _term_matches(self, node, scope):
        """Return the matching UIDs and the actual read strategy for diagnostics."""
        field, (value,) = node.fields[0]
        base, _, modifier = field.partition(".")
        if field == "engine":
            return self.indexer.get_engine_uids(value, scope), "engine"
        if base in {"ptr", "lastptr"}:
            return self.indexer.get_ptr_uids(field, value, scope), "ptr"
        if field == "net":
            network_scope = self.scope if self.uses[node] > 1 else scope
            # pylint: disable-next=protected-access
            return self.indexer._get_uids_for_net_value(value, network_scope), "network"
        if base == "http_headval" or modifier not in {"", "bg", "begin", "lk", "like"}:
            return self._legacy_matches(node, scope), "legacy"
        if modifier:
            return self._text_matches(base, modifier, value, scope)
        return self._exact_matches(node, scope)

    def _exact_matches(self, node, scope):
        """Only cache exact memberships that can be reused across OR branches."""
        key = _counter_key(node)
        candidates = self.scope if self.uses[node] > 1 else scope
        if candidates is not None and self.counts.get(key, 0) > len(candidates):
            return probe_members(self.indexer.r, key, candidates), "smismember"
        return set(self.indexer.r.smembers(key)), "smembers"

    def _legacy_matches(self, node, scope):
        """Keep the original matcher for order-sensitive and legacy criteria."""
        if scope is None:
            return set(self.indexer.get_uids_by_criteria(node.criteria()))
        return set(self.indexer.get_uids_by_criteria_scoped(node.criteria(), scope))

    def _text_matches(self, field, modifier, value, scope):
        """Seek prefixes directly and prefer verified UID pairs for substrings."""
        if modifier in {"bg", "begin"}:
            keys = self._matching_keys(f"{field}:{value}")
            batched = self.batch_catalogues is not None
            hits = posting_matches(self.indexer.r, keys, scope, probe=batched)
            return hits, "prefix_probe" if batched else "prefix"
        if (
            self.batch_catalogues is not None
            and self.batch_window is not None
            and field == "fqdn_requested"
        ):
            return self._batch_requested_names(value, scope), "requested_names"
        prefix = field + ":"
        if (
            self.batch_catalogues is None
            or (prefix, value) not in self.batch_catalogues
        ):
            # Reordering a prefix before a substring can turn a catalogue
            # lookup into a small UID probe. Do not lose forward-only rows.
            hits = self.indexer.scoped_substring(
                field, value, scope, narrowed=scope is not self.scope
            )
            if hits is not None:
                return hits, "uid_values"
        keys = self._matching_keys(prefix, value)
        return posting_matches(self.indexer.r, keys, scope), "substring_scan"

    def _leaf(self, node, scope):
        if self.diagnostics is not None:
            started = time.perf_counter()
            before = self._read_totals()
        cached = node in self.cache
        if cached:
            result, strategy = self.cache[node], "cache"
        elif node.kind == "legacy":
            # Header groups depend on the original scope and field order.
            result, strategy = self._legacy_matches(node, self.scope), "legacy"
        else:
            result, strategy = self._term_matches(node, scope)
            # Cache only repeated direct predicates, scoped to this execution's
            # root, never a narrower branch whose omissions would poison reuse.
            if self.uses[node] > 1 and _counter_key(node) is not None:
                if self.scope is not None:
                    result = result.intersection(self.scope)
                self.cache[node] = result
        result = result.intersection(scope) if scope is not None else set(result)
        if self.diagnostics is not None:
            commands, pipelines = self._read_totals()
            self.events.append(
                {
                    "predicate": self.labels[node],
                    "strategy": strategy,
                    "elapsed_ms": (time.perf_counter() - started) * 1000,
                    "commands": commands - before[0],
                    "pipelines": pipelines - before[1],
                    "estimate": self.estimate(node),
                    "input_uids": None if scope is None else len(scope),
                    "matched_uids": len(result),
                    "cached": cached,
                    "legacy": node.kind == "legacy",
                }
            )
        return result

    def _read_totals(self):
        """Use existing request counters without issuing diagnostic reads."""
        stats = getattr(self.diagnostics, "kvrocks", {})
        commands = sum(
            row["direct_calls"] + row["pipeline_calls"]
            for row in stats.get("commands", {}).values()
        )
        return commands, stats.get("pipeline_executions", 0)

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

    def _matching_keys(self, prefix, substring=""):
        """Cache small catalogues and stream wider matches without retaining them."""
        cache_key = prefix, substring
        if self.batch_catalogues is None:
            return self.indexer.matching_keys(prefix, substring)
        if cache_key in self.batch_catalogues:
            return self.batch_catalogues[cache_key]
        keys = self.indexer.matching_keys(prefix, substring)
        first = tuple(islice(keys, 129))
        if len(first) > 128:
            return chain(first, keys)
        self.batch_catalogues[cache_key] = first
        return first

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

        keys = self.indexer.matching_keys("fqdn_requested:", needle)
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
        if self.batch_catalogues is None:
            self.batch_catalogues = {}
        self.scope = set(uids)
        self.cache.clear()
        self.events = []
        result = self.execute()
        if self.diagnostics is not None:
            # Keep steps for the last batch, plus bounded totals across batches.
            for step in self.events:
                costs = self.batch_costs.setdefault(step["predicate"], {})
                totals = costs.setdefault(step["strategy"], Counter())
                totals["calls"] += 1
                for key in ("commands", "pipelines", "elapsed_ms"):
                    totals[key] += step[key]
            self.diagnostics.planner["batch_totals"] = self.batch_costs
        return result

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
