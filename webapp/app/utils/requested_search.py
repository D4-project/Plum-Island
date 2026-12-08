"""Resolve Boolean and date constraints against co-observed requested identities."""

import ipaddress
import json
from itertools import islice

try:
    from . import requested_history
    from .search_existence import (
        group_matches,
        name_term,
        _seed_keys,
        evaluate_observation_batch,
        plan_terms,
    )
    from .search_plan import build_plan
except ImportError:
    import requested_history
    from search_existence import (
        group_matches,
        name_term,
        _seed_keys,
        evaluate_observation_batch,
        plan_terms,
    )
    from search_plan import build_plan


class RequestedMatches:
    """Corrections for shared UIDs. Single-scope captures use the normal planner."""

    def __init__(self):
        self.shared = set()
        self.rows = {}
        self.names = {}
        self.proofs = {}

    @classmethod
    def load(
        cls,
        indexer,
        criteria,
        start,
        end,
        *,
        overlap=False,
        candidates=None,
        progress=None,
        keep_proofs=False,
    ):
        result = cls()
        plan = build_plan(criteria, scoped_membership=True, factor=False)
        terms = tuple(dict.fromkeys(plan_terms(plan)))
        if not any(map(name_term, terms)):
            return result
        if candidates is None:
            seeds = _seed_keys(plan)
            if seeds and all(
                key.startswith(("fqdn_requested:", "domain_requested:"))
                and indexer.r.scard(key) <= 256
                for key in seeds
            ):
                candidates = (
                    uid for key in seeds for uid in indexer.r.sscan_iter(key, count=256)
                )
            else:
                candidates = timeline_uids(indexer.r, start, "+inf" if overlap else end)
        candidates = iter(candidates)
        while batch := list(islice(candidates, 256)):
            if progress:
                progress(len(result.shared))
            batch = list(
                dict.fromkeys(uid for uid in batch if uid not in result.shared)
            )
            histories = requested_history.read_histories(indexer.r, batch)
            multi = list(histories)
            result.shared.update(multi)
            if not multi:
                continue
            ips = indexer.get_ip_from_uids(multi)
            entries = [
                (uid, ipaddress.ip_address(ip))
                for ip, ids in ips.items()
                for uid in ids
            ]
            for uid, ip, predicates in evaluate_observation_batch(
                indexer, terms, entries
            ):
                for key, (first, last) in histories[uid].items():
                    if (
                        last is None
                        or last < start
                        or (first if overlap else last) > end
                    ):
                        continue
                    proof = group_matches(indexer, plan, predicates, key)
                    if proof is None:
                        continue
                    if keep_proofs:
                        result.proofs.setdefault(uid, []).append(proof)
                    row = result.rows.setdefault(str(ip), {}).setdefault(
                        uid, dict(first_seen=first, last_seen=last)
                    )
                    row["first_seen"] = min(row["first_seen"], first)
                    row["last_seen"] = max(row["last_seen"], last)
                    result.names.setdefault(uid, set()).update(json.loads(key)[0])
        return result

    def apply(self, ip_map):
        if not self.shared:
            return ip_map
        rows = {ip: set(uids) - self.shared for ip, uids in ip_map.items()}
        for ip, matches in self.rows.items():
            rows.setdefault(ip, set()).update(matches)
        return {ip: sorted(uids) for ip, uids in rows.items() if uids}

    def timestamps(self, timestamps):
        for ip, rows in self.rows.items():
            if ip not in timestamps:
                continue
            record = timestamps[ip]
            record.update({uid: dates for uid, dates in rows.items() if uid in record})
            dates = [
                dates
                for uid, dates in record.items()
                if uid not in ("min_seen", "max_seen")
            ]
            record["min_seen"] = min(
                (d["first_seen"] for d in dates if d["first_seen"] is not None),
                default=None,
            )
            record["max_seen"] = max(
                (d["last_seen"] for d in dates if d["last_seen"] is not None),
                default=None,
            )
        return timestamps

    def hostnames(self, hostnames):
        for uid in hostnames.keys() & self.names.keys():
            hostnames[uid] = sorted(self.names[uid])
        return hostnames


def timeline_uids(client, start, end):
    offset = 0
    while True:
        page = client.zrevrangebyscore(
            requested_history.TIMELINE, end, start, start=offset, num=256
        )
        for member in page:
            yield member.partition("|")[0]
        if len(page) < 256:
            return
        offset += len(page)
