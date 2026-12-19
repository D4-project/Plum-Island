#!/bin/env python

"""
This is the main module for searching using kvrocks.
It contains all the logic to find something.
"""

try:
    from .kvrocks_document_index import KvrocksDocumentIndex
    from .search_postings import posting_matches, probe_members
    from .index_generations import GenerationClient, READER_SCOPE
    from .ptr_index import read_latest_ptrs
except ImportError:
    from kvrocks_document_index import KvrocksDocumentIndex
    from search_postings import posting_matches, probe_members
    from index_generations import GenerationClient, READER_SCOPE
    from ptr_index import read_latest_ptrs
import ipaddress
from itertools import chain, islice
import logging
import re
import redis
from redis.backoff import NoBackoff
from redis.retry import Retry

logger = logging.getLogger("flask_appbuilder")
HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9a-z]+$")


def _scan_matching_keys(client, pattern, count, predicate):
    """Filter managed keys before ownership lookups and legacy keys after SCAN."""
    if isinstance(client, GenerationClient):
        return client.scan_iter(match=pattern, count=count, predicate=predicate)
    return filter(predicate, client.scan_iter(match=pattern, count=count))


def _criteria_values(values):
    """Keep list operands ordered and treat each scalar as one operand."""
    return values if isinstance(values, list) else [values]


class KVrocksIndexer(KvrocksDocumentIndex):
    """Manage Kvrocks search indexes and document metadata."""

    # Bound extra reads and use fields with paired value sets per managed UID.
    SCOPED_SUBSTRING_FIELDS = frozenset(
        {"http_title", "http_server", "banner", "fqdn_requested"}
    )
    SCOPED_SUBSTRING_LIMIT = 128
    # One Discovery count batch. Larger windows share a single catalogue pass.
    SUBSTRING_WINDOW_LIMIT = 2048
    CERTIFICATE_FIELDS = frozenset(
        {"x509_subject", "x509_issuer", "x509_subject_cn", "x509_issuer_cn"}
    )
    PTR_FIELDS = frozenset({"ptr", "lastptr"})
    PTR_BATCH_SIZE = 256
    TAG_CATALOGUE_BATCH_SIZE = 500
    accepts_source_documents = True

    def __init__(self, host="localhost", port=6666, socket_timeout=10):
        self.raw = redis.Redis(
            host=host,
            port=port,
            decode_responses=True,
            db=0,
            socket_connect_timeout=socket_timeout,
            socket_timeout=socket_timeout,
            protocol=2,
            lib_name=None,
            lib_version=None,
            retry=Retry(NoBackoff(), 0),
        )
        self._endpoint = (host, port)
        self._r = GenerationClient(self.raw)
        self._automatic_generation = True

    @property
    def r(self):
        """Share a generation across all clients used by one request or export."""
        scope = READER_SCOPE.get()
        if getattr(self, "_automatic_generation", False) and scope is not None:
            if self._endpoint not in scope:
                scope[self._endpoint] = GenerationClient(self.raw)
            return scope[self._endpoint]
        return self._r

    @r.setter
    def r(self, client):
        """Explicit internal writers and test doubles own their keyspace."""
        self._r = client
        self._automatic_generation = False

    def flushdb(self):
        """
        This method will drop the index database
        """
        self.r.flushdb()

    def objects_count(self):
        """
        This methods returns the object count
        """
        all_counts = {
            "ip_count": self.r.scard("all_ips"),
            "uid_count": self.r.scard("all_uids"),
        }
        return all_counts

    def get_indexed_values(self, field, prefix="", limit=100):
        """
        Return distinct indexed values for one field, optionally filtered by prefix.
        """
        field = str(field or "").strip().lower()
        if not field:
            return []

        prefix = str(prefix or "").strip().lower()
        pattern = f"{field}:{prefix}*" if prefix else f"{field}:*"
        count = min(max(limit, 1), 1000)
        client = self.r
        if isinstance(client, GenerationClient):
            field_prefix = f"{field}:"
            keys = _scan_matching_keys(
                client, pattern, count, lambda key: key.startswith(field_prefix)
            )
        else:
            keys = client.scan_iter(match=pattern, count=count)
        values = []
        seen = set()
        for key in keys:
            value = key.split(":", 1)[1].strip().lower()
            if not value or value in seen:
                continue
            seen.add(value)
            values.append(value)
            if len(values) >= limit:
                break
        return values

    def get_observed_tags(self):
        """Return catalogue candidates still attached to at least one document.

        Never enumerate UID sets or scan the keyspace during a page request.
        Obsolete candidates stay harmlessly in the catalogue: pruning them here
        could race with an index writer adding the same tag again.
        """
        candidates = sorted(self.r.smembers(self.TAG_CATALOGUE_KEY))
        observed = []
        for offset in range(0, len(candidates), self.TAG_CATALOGUE_BATCH_SIZE):
            batch = candidates[offset : offset + self.TAG_CATALOGUE_BATCH_SIZE]
            pipe = self.r.pipeline(transaction=False)
            for tag in batch:
                pipe.scard(f"tag:{tag}")
            observed.extend(tag for tag, count in zip(batch, pipe.execute()) if count)
        return observed

    def backfill_tag_catalogue(self, batch_size=500, progress=None):
        """Seed existing reverse tag keys without reading document memberships.

        This explicit maintenance scan only adds candidates; it never replaces
        the catalogue, so concurrent ingestion cannot lose newly observed tags.
        Reads filter empty reverse indexes before adding each bounded batch.
        """
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        scanned = 0
        batch = []
        for key in self.r.scan_iter(match="tag:*", count=batch_size):
            batch.append(key.removeprefix("tag:"))
            if len(batch) >= batch_size:
                self._seed_tag_candidates(batch)
                scanned += len(batch)
                batch.clear()
                if progress:
                    progress(scanned)
        if batch:
            self._seed_tag_candidates(batch)
            scanned += len(batch)
        return scanned

    def _seed_tag_candidates(self, candidates):
        """Add nonempty existing tag indexes to the idempotent candidate set."""
        pipe = self.r.pipeline(transaction=False)
        for tag in candidates:
            pipe.scard(f"tag:{tag}")
        values = [tag for tag, count in zip(candidates, pipe.execute()) if count]
        if values:
            self.r.sadd(self.TAG_CATALOGUE_KEY, *values)

    def get_uids_by_time_range(self, from_ts, to_ts):
        """
        Return document UIDs whose [first_seen, last_seen] overlaps the range.
        """
        from_ts, to_ts = self.normalize_seen_range(from_ts, to_ts)
        if from_ts is None or to_ts is None:
            return set()

        seen_after_start = set(self.r.zrangebyscore("last_seen_index", from_ts, "+inf"))
        started_before_end = set(
            self.r.zrangebyscore("first_seen_index", "-inf", to_ts)
        )
        return seen_after_start.intersection(started_before_end)

    def get_uids_by_last_seen_range(self, from_ts, to_ts):
        """
        Return document UIDs whose last_seen is inside the range.
        """
        from_ts, to_ts = self.normalize_seen_range(from_ts, to_ts)
        if from_ts is None or to_ts is None:
            return set()
        return set(self.r.zrangebyscore("last_seen_index", from_ts, to_ts))

    def _filter_uids_by_network(self, uids, network):
        """
        Keep only UIDs whose indexed IP is inside the requested CIDR.
        """
        uids = list(uids or [])
        if not uids:
            return set()

        pipe = self.r.pipeline(transaction=False)
        for uid in uids:
            pipe.get(f"uid:{uid}")
        ip_values = pipe.execute()

        filtered = set()
        for uid, ip_value in zip(uids, ip_values):
            if not ip_value:
                continue
            try:
                if ipaddress.ip_address(ip_value) in network:
                    filtered.add(uid)
            except ValueError:
                continue
        return filtered

    def _get_uids_for_net_value(self, net_val, scoped_uids=None):
        """
        Resolve one CIDR query, including masks not directly indexed in Kvrocks.
        """
        try:
            network = ipaddress.ip_network(str(net_val).strip(), strict=False)
        except ValueError:
            return set()

        candidate_uids = set()
        prefixlen = network.prefixlen

        if 16 <= prefixlen <= 24:
            candidate_uids = set(self.r.smembers(f"net:{network.with_prefixlen}"))
        elif prefixlen > 24:
            parent = network.supernet(new_prefix=24)
            candidate_uids = set(self.r.smembers(f"net:{parent.with_prefixlen}"))
        else:
            for subnet in network.subnets(new_prefix=16):
                candidate_uids.update(self.r.smembers(f"net:{subnet.with_prefixlen}"))

        if scoped_uids is not None:
            candidate_uids.intersection_update(set(scoped_uids))

        if prefixlen < 16 or prefixlen > 24:
            candidate_uids = self._filter_uids_by_network(candidate_uids, network)

        return candidate_uids

    @staticmethod
    def _split_field_modifier(field):
        """
        Split a search field into base field and optional modifier suffix.
        """
        parts = str(field or "").split(".")
        base_field = parts[0]
        suffix = parts[1] if len(parts) > 1 else ""
        return base_field, suffix

    @staticmethod
    def _modifier_matches(indexed_value, search_value, suffix):
        """
        Return whether an indexed value matches a search modifier.
        """
        if suffix in ("like", "lk"):
            return search_value in indexed_value
        if suffix in ("begin", "bg"):
            return indexed_value.startswith(search_value)
        return False

    @staticmethod
    def _escape_redis_glob(value):
        """
        Escape Redis glob metacharacters used by SCAN MATCH.
        """
        return "".join(f"\\{char}" if char in "\\*?[]" else char for char in str(value))

    def matching_keys(self, prefix, substring=""):
        """Filter literal values before resolving ownership, including tombstones."""
        pattern = self._escape_redis_glob(prefix) + "*"

        def matches(key):
            return key.startswith(prefix) and substring in key[len(prefix) :]

        count = 500 if isinstance(self.r, GenerationClient) else None
        return _scan_matching_keys(self.r, pattern, count, matches)

    def _get_uids_for_prefix(self, key_prefix, value, scoped_uids=None):
        """Seek the literal field and value prefix in each visible generation."""
        if scoped_uids is not None and not scoped_uids:
            return set()
        prefix = f"{key_prefix}{value}"
        return posting_matches(self.r, self.matching_keys(prefix), scoped_uids)

    def _match_small_substring_scope(self, field, value, uids, *, require_values=False):
        """Use per-UID values when managed coverage supports absence checks."""
        client = self.r
        if (
            not isinstance(client, GenerationClient)
            or len(uids) > self.SCOPED_SUBSTRING_LIMIT
            or not (
                field in self.SCOPED_SUBSTRING_FIELDS
                or (require_values and field in self.CERTIFICATE_FIELDS)
            )
            or not client.chain()[0]
        ):
            return None
        candidates = sorted(uids)
        pipe = client.pipeline(transaction=False)
        pipe.mget(*(f"coverage:{uid}" for uid in candidates))
        if not all(pipe.execute()[0]):
            return None

        for uid in candidates:
            pipe.smembers(f"{field}s:{uid}")
        rows = pipe.execute()
        # Newly accelerated cases must not treat a missing reverse index as
        # proof of absence. Verify even non-matching values against the posting.
        if require_values and not all(rows):
            return None
        matches = [
            (uid, indexed)
            for uid, values in zip(candidates, rows)
            for indexed in values
            if require_values or value in indexed
        ]
        if not matches:
            return set()

        # A stale value must not create a match. If an index pair disagrees,
        # the established value-to-UID lookup still decides the result.
        for uid, indexed in matches:
            pipe.sismember(f"{field}:{indexed}", uid)
        if not all(pipe.execute()):
            return None
        return {uid for uid, indexed in matches if value in indexed}

    def scoped_substring(self, field, value, scope, *, narrowed=False):
        """Return verified UID matches or None to request the forward catalogue."""
        if scope is None or len(scope) > self.SUBSTRING_WINDOW_LIMIT:
            return None
        require_values = (
            narrowed
            or len(scope) > self.SCOPED_SUBSTRING_LIMIT
            or field in self.CERTIFICATE_FIELDS
        )
        matches = set()
        remaining = iter(scope)
        while batch := list(islice(remaining, self.SCOPED_SUBSTRING_LIMIT)):
            hits = self._match_small_substring_scope(
                field, value, batch, require_values=require_values
            )
            if hits is None:
                return None
            matches.update(hits)
        return matches

    def _get_uids_for_substring(self, field, value, scoped_uids):
        """Match a substring using a bounded candidate scope or the value index."""
        if not scoped_uids:
            return set()
        local = self._match_small_substring_scope(field, value, scoped_uids)
        if local is not None:
            return local
        return posting_matches(
            self.r, self.matching_keys(f"{field}:", value), scoped_uids
        )

    def get_ptr_uids(self, field, value, scoped_uids=None):
        """Find PTR evidence, with latest selection independent of the UID scope."""
        base, modifier = self._split_field_modifier(field)
        if modifier in {"not", "nt"} or scoped_uids == set():
            return set()
        value = value.strip().lower()
        if not modifier:
            value = value.rstrip(".")
        if not value:
            return set()
        if scoped_uids is not None and len(scoped_uids) <= self.SCOPED_SUBSTRING_LIMIT:
            if base == "lastptr":
                ips = self.get_ip_from_uids(scoped_uids)
                latest = read_latest_ptrs(self.r, ips)
                return {
                    uid
                    for ip, uids in ips.items()
                    if any(
                        self.ptr_value_matches(name, value, modifier)
                        for name in latest.get(ip, ())
                    )
                    for uid in uids
                }
            pipe = self.r.pipeline(transaction=False)
            for uid in scoped_uids:
                pipe.hgetall(f"ptr_seen:{uid}")
            return {
                uid
                for uid, history in zip(scoped_uids, pipe.execute())
                if any(
                    self.ptr_value_matches(name, value, modifier) for name in history
                )
            }

        if not modifier:
            matches = self.r.smembers(f"ptr:{value}")
        else:
            matches = self._get_ptr_value_uids(value, modifier)
        if base == "ptr":
            return matches if scoped_uids is None else matches.intersection(scoped_uids)
        return self._expand_latest_ptr_uids(matches, value, modifier, scoped_uids)

    def _get_ptr_value_uids(self, value, modifier):
        """Resolve only matching PTR keys and batch their membership reads."""
        client = self.r
        pattern = "ptr:*"
        if modifier in {"bg", "begin"}:
            pattern = f"ptr:{self._escape_redis_glob(value)}*"

        def matches(key):
            return self.ptr_value_matches(key[4:], value, modifier)

        batch_size = self.PTR_BATCH_SIZE
        keys = _scan_matching_keys(client, pattern, batch_size, matches)
        pipe = client.pipeline(transaction=False)
        result = set()
        while batch := list(islice(keys, batch_size)):
            for key in batch:
                pipe.smembers(key)
            result.update(*pipe.execute())
        return result

    def _expand_latest_ptr_uids(self, candidates, value, modifier, scoped_uids):
        """Verify PTR candidate IPs in bounded batches and expand to their UIDs."""
        candidates = list(candidates)
        ips = set()
        for offset in range(0, len(candidates), self.PTR_BATCH_SIZE):
            ips.update(
                self.get_ip_from_uids(candidates[offset : offset + self.PTR_BATCH_SIZE])
            )
        ips = sorted(ips)
        matches = set()
        pipe = self.r.pipeline(transaction=False)
        for offset in range(0, len(ips), self.PTR_BATCH_SIZE):
            latest = read_latest_ptrs(
                self.r, ips[offset : offset + self.PTR_BATCH_SIZE]
            )
            for ip, names in latest.items():
                if any(self.ptr_value_matches(name, value, modifier) for name in names):
                    pipe.smembers(f"ip:{ip}")
            for uids in pipe.execute():
                matches.update(
                    uids if scoped_uids is None else uids.intersection(scoped_uids)
                )
        return matches

    @classmethod
    def ptr_value_matches(cls, name, value, modifier):
        """Check normalized PTR names using the standard literal modifiers."""
        return (
            cls._modifier_matches(name, value, modifier) if modifier else name == value
        )

    def _filter_ptr_criteria(self, criteria, scope):
        """Intersect repeated PTR values and keep the original criterion order."""
        for field, values in criteria.items():
            for value in values if isinstance(values, list) else [values]:
                scope = self.get_ptr_uids(field, value, scope)
                if not scope:
                    return []
        return list(scope or ())

    @classmethod
    def _ptr_criteria(cls, criteria):
        """Select criteria that require the PTR index."""
        return {
            key: value
            for key, value in criteria.items()
            if key.partition(".")[0] in cls.PTR_FIELDS
        }

    def _get_uids_for_http_headval(self, raw_value, suffix="", scoped_uids=None):
        """
        Resolve http_headval:header[.modifier]:value against exact header names.
        """
        raw_value = str(raw_value or "").strip().lower()
        if ":" not in raw_value:
            return set()

        header_name, search_value = raw_value.split(":", 1)
        header_name = header_name.strip()
        search_value = search_value.strip()
        if (
            not header_name
            or not search_value
            or len(header_name) > 128
            or not HTTP_HEADER_NAME_RE.fullmatch(header_name)
        ):
            return set()

        scoped_uids = set(scoped_uids) if scoped_uids is not None else None
        if not suffix:
            uids = set(self.r.smembers(f"http_headval:{header_name}:{search_value}"))
            return uids.intersection(scoped_uids) if scoped_uids is not None else uids

        if suffix not in ("like", "lk", "begin", "bg"):
            return set()

        key_prefix = f"http_headval:{header_name}:"
        if suffix in ("begin", "bg"):
            return self._get_uids_for_prefix(key_prefix, search_value, scoped_uids)

        return posting_matches(
            self.r, self.matching_keys(key_prefix, search_value), scoped_uids
        )

    def get_engine_uids(self, engine, scoped_uids=None):
        """Only Masscan is indexed; all other existing reports default to Nmap."""
        engine = str(engine).strip().lower()
        if engine not in ("nmap", "masscan"):
            return set()
        if scoped_uids is None:
            if engine == "masscan":
                return set(self.r.smembers("engine:masscan"))
            candidates = set(self.r.smembers("all_uids"))
        else:
            candidates = set(scoped_uids)
        if not candidates:
            return set()
        count = self.r.scard("engine:masscan")
        if count <= len(candidates):
            matches = (
                set(self.r.smembers("engine:masscan")).intersection(candidates)
                if count
                else set()
            )
        else:
            matches = probe_members(self.r, "engine:masscan", candidates)
        if engine == "masscan":
            return matches
        return candidates.difference(matches) if matches else candidates

    def _address_seeds(self, criteria, scope=None):
        """Consume IP/CIDR terms and union their memberships before filtering."""
        if "ip" not in criteria and "net" not in criteria:
            return None
        candidates = set()
        for ip in _criteria_values(criteria.pop("ip", [])):
            candidates.update(self.r.smembers(f"ip:{ip}"))
        for network in _criteria_values(criteria.pop("net", [])):
            candidates.update(self._get_uids_for_net_value(network, scope))
        return candidates

    def _exact_seed(self, criteria):
        """Consume the first nonempty exact or header-value posting in query order."""
        for field, operands in criteria.items():
            values = _criteria_values(operands)
            for index, value in enumerate(values):
                base, suffix = self._split_field_modifier(field)
                if base == "http_headval":
                    matches = self._get_uids_for_http_headval(value, suffix)
                elif not suffix:
                    logger.debug("Generate partial result by Looking at %s", base)
                    matches = self.r.smembers(f"{base}:{value}")
                else:
                    continue
                if matches:
                    rest = values[:index] + values[index + 1 :]
                    if rest:
                        criteria[field] = rest
                    else:
                        criteria.pop(field)
                    return set(matches)
        return None

    def _prefix_seed(self, prefix, values):
        """Intersect repeated prefix terms without scanning the whole field."""
        candidates = None
        for value in _criteria_values(values):
            candidates = self._get_uids_for_prefix(prefix, value, candidates)
            if not candidates:
                break
        return candidates

    def _modifier_seed(self, criteria):
        """Seed a modifier-only query using the first non-port field if present."""
        field = None
        for field in criteria:
            if not field.startswith("port."):
                break
        if field is None:
            return set()

        base, suffix = self._split_field_modifier(field)
        if base == "http_headval":
            matches = set()
            for value in _criteria_values(criteria.pop(field)):
                matches.update(self._get_uids_for_http_headval(value, suffix))
            return matches
        if suffix in ("begin", "bg") and criteria[field]:
            return self._prefix_seed(f"{base}:", criteria.pop(field))

        logger.debug("No usable criteria get uid list from Base field: %s", base)
        matches = set()
        for key in self.r.scan_iter(match=f"{base}:*", count=1000):
            matches.update(self.r.smembers(key))
        return matches

    def _match_field(self, field, value, candidates):
        """Keep the surviving candidates for one criterion and its modifier."""
        base, suffix = self._split_field_modifier(field)
        if base == "http_headval":
            return candidates.intersection(
                self._get_uids_for_http_headval(value, suffix, scoped_uids=candidates)
            )
        if suffix in ("begin", "bg"):
            return self._get_uids_for_prefix(f"{base}:", value, candidates)
        if suffix in ("like", "lk"):
            return self._get_uids_for_substring(base, value, candidates)
        if suffix in ("not", "nt"):
            return set()
        return candidates.intersection(self.r.smembers(f"{base}:{value}"))

    def _match_fields(self, criteria, candidates, *, stop_on_empty=False):
        """Intersect the remaining terms, preserving the scoped early exit."""
        for field, values in criteria.items():
            for value in _criteria_values(values):
                candidates = self._match_field(field, value, candidates)
                if stop_on_empty and not candidates:
                    return []
        return list(candidates)

    def _match_engines(self, engines, candidates):
        """Keep engine terms in order, including the implicit Nmap complement."""
        for engine in _criteria_values(engines):
            candidates = self.get_engine_uids(engine, candidates)
        return list(candidates or ())

    def get_uids_by_criteria(self, criteria: dict):
        """Find matching UIDs, using exact postings before a catalogue scan."""
        if not criteria:
            return []
        remaining = dict(criteria)
        if ptr_criteria := self._ptr_criteria(criteria):
            for key in ptr_criteria:
                remaining.pop(key)
            scope = set(self.get_uids_by_criteria(remaining)) if remaining else None
            return self._filter_ptr_criteria(ptr_criteria, scope)
        if "engine" in remaining:
            engines = remaining.pop("engine")
            scope = set(self.get_uids_by_criteria(remaining)) if remaining else None
            return self._match_engines(engines, scope)

        candidates = self._address_seeds(remaining)
        if candidates is None:
            logger.debug("No IP/NET specified, get base UID")
            candidates = self._exact_seed(remaining)
        if candidates is None:
            logger.debug("No plein search, looking by any modifier")
            candidates = self._modifier_seed(remaining)
            if not candidates:
                return []
        return self._match_fields(remaining, candidates)

    def get_uids_by_criteria_scoped(self, criteria: dict, scoped_uids):
        """Return matches inside the given scope without expanding its UIDs."""
        candidates = set(scoped_uids or [])
        if not criteria or not candidates:
            return []

        remaining = dict(criteria)
        if ptr_criteria := self._ptr_criteria(criteria):
            for key in ptr_criteria:
                remaining.pop(key)
            if remaining:
                candidates = set(
                    self.get_uids_by_criteria_scoped(remaining, candidates)
                )
            return self._filter_ptr_criteria(ptr_criteria, candidates)
        if "engine" in remaining:
            engines = remaining.pop("engine")
            if remaining:
                candidates = set(
                    self.get_uids_by_criteria_scoped(remaining, candidates)
                )
            return self._match_engines(engines, candidates)

        addresses = self._address_seeds(remaining, candidates)
        if addresses is not None:
            candidates = candidates.intersection(addresses)
            if not candidates:
                return []
        return self._match_fields(remaining, candidates, stop_on_empty=True)

    def get_ip_info(self, ip):
        """
        Get info for a given IP
        """

        uids = self.r.smembers(f"ip:{ip}")
        pipe = self.r.pipeline()
        for uid in uids:
            pipe.hgetall(f"doc:{uid}")
        results_raw = pipe.execute()
        results = {}
        for uid, data in zip(uids, results_raw):
            results[uid] = {
                "first_seen": self.normalize_timestamp(data.get("first_seen")),
                "last_seen": self.normalize_timestamp(data.get("last_seen")),
            }
        return results

    def get_ip_from_uids(self, uid_list):
        """Group UIDs by their stored IP using bounded multi-key reads."""
        uids = list(uid_list)
        if not uids:
            return {}
        pipe = self.r.pipeline(transaction=False)
        for offset in range(0, len(uids), 500):
            pipe.mget(*(f"uid:{uid}" for uid in uids[offset : offset + 500]))
        ips = chain.from_iterable(pipe.execute())
        ip_map = {}
        for uid, ip in zip(uids, ips):
            if ip:
                ip_map.setdefault(ip, []).append(uid)
        return ip_map

    def get_requested_hostnames_for_uids(self, uid_list):
        """
        Return requested hostnames indexed for each UID.
        """
        uid_list = [str(uid) for uid in uid_list or [] if uid]
        if not uid_list:
            return {}

        pipe = self.r.pipeline()
        for uid in uid_list:
            pipe.smembers(f"fqdn_requesteds:{uid}")

        results = pipe.execute()
        return {
            uid: sorted(
                {
                    str(hostname or "").strip().lower()
                    for hostname in hostnames or []
                    if str(hostname or "").strip()
                }
            )
            for uid, hostnames in zip(uid_list, results)
        }

    def get_timestamp_from_uid(self, uid):
        """
        This Function ask doc timestamp ( last first)

        :param uid: Document UUID in kvrocks

        127.0.0.1:6666> HGETALL doc:a64dd35e-f1d1-59cf-bd71-dff5affffd8a
            1) "first_seen"
            2) "1767778159"
            3) "ip"
            4) "104.18.34.219"
            5) "last_seen"
            6) "1767778159"

        """
        pipe = self.r.pipeline()
        pipe.hgetall(f"doc:{uid}")
        results_raw = pipe.execute()
        data = results_raw[0] if results_raw else {}
        first_seen, last_seen = self.normalize_seen_range(
            data.get("first_seen"), data.get("last_seen")
        )
        return {
            "first_seen": first_seen,
            "last_seen": last_seen,
        }

    def get_timestamp_for_ip(self, ip, scoped_uids=None):
        """
        Read timestamps for an IP, optionally restricted to matching UIDs.

        None keeps full history; an empty scope selects no documents. Intersect
        with IP membership before reading metadata so incomplete indexes retain
        the same behavior as reading full history and filtering afterward.

        127.0.0.1:6666> smembers ip:146.0.178.196
            1) "0512bce3-96ef-54cc-861d-3eca8056eb1f"
            2) "404bd035-be3a-56b7-b517-f2620614969a"
            3) "4146fc22-7d71-572f-80c1-d89da512d8aa"
            4) "4388792d-2642-54e0-942b-f59f307c1c4c"
            ...

        """
        max_first_seen = 9999999999999
        max_last_seen = -1

        uids = self.r.smembers(f"ip:{ip}")
        if scoped_uids is not None:
            uids = uids.intersection(scoped_uids)
        pipe = self.r.pipeline()
        for uid in uids:
            pipe.hgetall(f"doc:{uid}")
        results_raw = pipe.execute()
        results = {}
        for uid, data in zip(uids, results_raw):
            first_seen, last_seen = self.normalize_seen_range(
                data.get("first_seen"), data.get("last_seen")
            )
            results[uid] = {
                "first_seen": first_seen,
                "last_seen": last_seen,
            }
            if first_seen is not None:
                max_first_seen = min(first_seen, max_first_seen)
            if last_seen is not None:
                max_last_seen = max(last_seen, max_last_seen)
        results["max_seen"] = max_last_seen if max_last_seen != -1 else None
        results["min_seen"] = (
            max_first_seen if max_first_seen != 9999999999999 else None
        )
        return results
