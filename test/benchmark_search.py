"""Replay a sparse substring query offline with a bounded-memory catalogue.

Run from the repository root with
`.venv/bin/python -m test.benchmark_search --keys 2000000`.
Compare pipeline counts across revisions. Elapsed time excludes network and disk.
"""

import argparse
from collections import deque
from contextlib import ExitStack
import json
from time import perf_counter

from test.test_kvrocks_search import (
    GenerationClient,
    MemoryClient,
    generation_prefix,
    isolated_search_view,
    make_indexer,
)
from test.test_search_generations import TITLE_OR_CERT
from search_debug import SearchDiagnostics


class SparseCatalogue(MemoryClient):
    """Simulate an active generation over a large legacy index.

    Only hits need stored postings. Stream the unrelated legacy keys so the
    benchmark does not keep millions of strings or pipeline traces in memory.
    """

    fields = ("http_title", "x509_subject", "x509_issuer")

    def __init__(self, keys):
        active = generation_prefix("active")
        super().__init__(
            {
                GenerationClient.owned("active"): {"http_title:trellix"},
                active + "http_title:trellix": {"title", "both"},
                "http_title:trellix": {"stale"},
                "x509_subject:cn=trellix": {"subject", "both"},
                "x509_issuer:o=trellix": {"issuer", "outside"},
            }
        )
        self.batches = deque(maxlen=0)
        self.keys = keys
        self.streamed = 0

    def scan_iter(self, match, count=None):
        yield from super().scan_iter(match, count)
        for offset, field in enumerate(self.fields):
            if match == f"{field}:*":
                for number in range(offset, self.keys, len(self.fields)):
                    self.streamed += 1
                    yield f"{field}:unrelated-{number}"


def measure(keys):
    """Return aggregate work and verify matches, deduplication and visibility."""
    store = SparseCatalogue(keys)
    indexer = make_indexer()
    indexer.r = GenerationClient(store, "active")
    indexer.r._chain = ["active", ""]  # pylint: disable=protected-access
    view = isolated_search_view(indexer)
    criteria, valid, error = view.parse_query(TITLE_OR_CERT)
    if not valid:
        raise ValueError(error)
    expected = {"title", "subject", "issuer", "both"}
    # Match the 594-candidate window in the original slow query.
    scope = expected | {"stale"}
    scope.update(str(i) for i in range(594 - len(scope)))
    with ExitStack() as cleanup:
        stats = SearchDiagnostics(cleanup)
        stats.instrument(indexer.r)
        started = perf_counter()
        # pylint: disable-next=protected-access
        result = view._get_matching_uids(indexer, criteria, scope)
        elapsed = perf_counter() - started
    if result != expected:
        raise AssertionError(f"Unexpected UID set: {result!r}")
    return {
        "unrelated_keys": keys,
        "keys_streamed": store.streamed,
        "matched_uids": sorted(result),
        "pipelines": stats.kvrocks["pipeline_executions"],
        "simulated_seconds": round(elapsed, 3),
    }


def main():
    """Optionally enforce a target budget independently of the current baseline."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keys", type=int, default=100_000)
    parser.add_argument("--max-pipelines", type=int)
    args = parser.parse_args()
    if args.keys < 0:
        parser.error("--keys must be non-negative")
    report = measure(args.keys)
    print(json.dumps(report, indent=2))
    if args.max_pipelines is not None and report["pipelines"] > args.max_pipelines:
        raise SystemExit("Pipeline budget exceeded")


if __name__ == "__main__":
    main()
