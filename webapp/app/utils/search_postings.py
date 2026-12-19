"""Bound the cost of reading value-to-UID sets through the pinned reader."""

from itertools import chain, islice

try:
    from .index_generations import GenerationClient
except ImportError:
    from index_generations import GenerationClient


PROBE_SIZE = 500
KEY_BATCH_SIZE = 16
MAX_BATCHED_SET_SIZE = 4096


def probe_members(client, key, candidates):
    """Check only candidate UIDs, with at most ten membership commands per trip."""
    matches = set()
    values = iter(candidates)
    while group := list(islice(values, 10 * PROBE_SIZE)):
        pipe = client.pipeline(transaction=False)
        for start in range(0, len(group), PROBE_SIZE):
            pipe.smismember(key, group[start : start + PROBE_SIZE])
        membership = chain.from_iterable(pipe.execute())
        matches.update(uid for uid, present in zip(group, membership) if present)
    return matches


def _read_group(client, group, scope):
    """Use cardinality to choose the smaller side. Never infer absence from SCARD."""
    pipe = client.pipeline(transaction=False)
    for key in group:
        pipe.scard(key)
    small = []
    for key, size in zip(group, pipe.execute()):
        if size > len(scope):
            yield probe_members(client, key, scope)
        elif size > MAX_BATCHED_SET_SIZE:
            # Keep large replies out of a multi-key pipeline.
            yield client.smembers(key).intersection(scope)
        else:
            small.append(key)
    if small:
        for key in small:
            pipe.smembers(key)
        for posting in pipe.execute():
            yield posting.intersection(scope)


def posting_matches(client, keys, scope, *, probe=False):
    """Union visible postings, retaining only UIDs from the supplied scope."""
    matches = set()
    if scope is not None and not scope:
        return matches
    if scope is None or (not probe and not isinstance(client, GenerationClient)):
        for key in keys:
            posting = client.smembers(key)
            matches.update(posting if scope is None else posting.intersection(scope))
        return matches

    candidates = tuple(scope) if len(scope) <= PROBE_SIZE else ()
    keys = iter(keys)
    while group := list(islice(keys, KEY_BATCH_SIZE)):
        # Avoid multiplying a wide prefix by hundreds of candidate UIDs.
        if candidates and len(candidates) * len(group) <= PROBE_SIZE:
            pipe = client.pipeline(transaction=False)
            for key in group:
                pipe.smismember(key, candidates)
            for flags in pipe.execute():
                matches.update(uid for uid, hit in zip(candidates, flags) if hit)
        else:
            for hits in _read_group(client, group, scope):
                matches.update(hits)
        if len(matches) == len(scope):
            break
    return matches
