#!/bin/env python

"""
This is the main module for searching using kvrocks.
It contains all the logic to find something.
"""

try:
    from .mutils import normalized_field_values
    from .timeutils import utcnow_iso
    from .index_generations import GenerationClient, READER_SCOPE
    from .ptr_index import merge_ptr_history, queue_ptr_history, read_latest_ptrs
except ImportError:
    from mutils import normalized_field_values
    from timeutils import utcnow_iso
    from index_generations import GenerationClient, READER_SCOPE
    from ptr_index import merge_ptr_history, queue_ptr_history, read_latest_ptrs
from datetime import datetime, timezone
import ipaddress
from itertools import chain, islice
import logging
import re
import redis
from redis.backoff import NoBackoff
from redis.retry import Retry
from netaddr import IPNetwork

logger = logging.getLogger("flask_appbuilder")
HTTP_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9a-z]+$")


def _scan_matching_keys(client, pattern, count, predicate):
    """Filter managed keys before ownership lookups and legacy keys after SCAN."""
    if isinstance(client, GenerationClient):
        return client.scan_iter(match=pattern, count=count, predicate=predicate)
    return filter(predicate, client.scan_iter(match=pattern, count=count))


class KVrocksIndexer:
    """Manage Kvrocks search indexes and document metadata."""

    TAG_CATALOGUE_KEY = "tag_catalogue"
    # Bound extra reads and use fields with paired value sets per managed UID.
    SCOPED_SUBSTRING_FIELDS = frozenset(
        {"http_title", "http_server", "banner", "fqdn_requested"}
    )
    SCOPED_SUBSTRING_LIMIT = 128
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

    @staticmethod
    def now_rfc():
        """
        Return a timedate that kvrosk is happy with.
        """
        return utcnow_iso()

    @staticmethod
    def normalize_timestamp(value):
        """
        Convert known timestamp formats to epoch seconds.
        """
        if value is None:
            return None

        if isinstance(value, (int, float)):
            timestamp = float(value)
        else:
            value = str(value).strip()
            if not value:
                return None

            try:
                timestamp = float(value)
            except ValueError:
                try:
                    if value.endswith("Z"):
                        value = f"{value[:-1]}+00:00"
                    date_value = datetime.fromisoformat(value)
                    if date_value.tzinfo is None:
                        date_value = date_value.replace(tzinfo=timezone.utc)
                    timestamp = date_value.timestamp()
                except ValueError:
                    return None

        if timestamp > 1_000_000_000_000:
            timestamp = timestamp / 1000
        if timestamp < 0:
            return None
        return int(timestamp)

    @classmethod
    def normalize_seen_range(cls, first_seen, last_seen):
        """
        Normalize first_seen/last_seen as an ordered epoch-second interval.
        """
        first_seen = cls.normalize_timestamp(first_seen)
        last_seen = cls.normalize_timestamp(last_seen)

        if first_seen is None and last_seen is None:
            return None, None
        if first_seen is None:
            first_seen = last_seen
        if last_seen is None:
            last_seen = first_seen
        if first_seen > last_seen:
            first_seen, last_seen = last_seen, first_seen
        return first_seen, last_seen

    @classmethod
    def merged_seen_range(cls, *records):
        """Keep both ends of the observation interval across repeated reports."""
        bounds = [
            stamp
            for record in records
            if record
            for stamp in cls.normalize_seen_range(
                record.get("first_seen"), record.get("last_seen")
            )
            if stamp is not None
        ]
        return (min(bounds), max(bounds)) if bounds else (None, None)

    @classmethod
    def document_ptr_history(cls, document):
        """Use source observation time even when document dates were merged."""
        history = document.get("_ptr_seen", {})
        observation = document.get("_ptr_observation")
        if not observation:
            return history
        names, timestamp = observation
        seen = cls.normalize_timestamp(timestamp)
        return merge_ptr_history(
            history, dict.fromkeys(names, -1 if seen is None else seen)
        )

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

    def _queue_tag_catalogue(self, pipe, docs):
        """Register distinct batch tags once, after their reverse-index writes."""
        values = {tag.lower() for doc in docs for tag in doc.get("tag", []) if tag}
        if values:
            pipe.sadd(self.TAG_CATALOGUE_KEY, *sorted(values))

    def add_documents_batch(self, docs, batch_size=10000, include_tags=True):
        """
        insert documents into the kvrocks.
        Each doc: dict with keys:
          uid, ip, parsed search fields

        it does "batch insertions", up to 10K per insert by default
        """

        keywords = [
            # "ip",
            "net",
            # "as",
            # "as_number",
            # "as_name",
            # "as_description",
            # "as_country",
            "fqdn",
            "fqdn_requested",
            "host",
            "domain",
            "domain_requested",
            "tld",
            "tag",
            # "url_path",
            "port",
            "port_protocol",
            "nodata",
            # "protocol",
            "http_title",
            "http_favicon_path",
            "http_favicon_mmhash",
            "http_favicon_md5",
            "http_favicon_sha256",
            # "http_filename",
            "http_cookiename",
            "http_etag",
            "http_header",
            "http_headval",
            "http_server",
            # "email",
            "x509_issuer",
            "x509_issuer_cn",
            "x509_md5",
            "x509_sha1",
            "x509_sha256",
            "x509_subject",
            "x509_subject_cn",
            "x509_san",
            # "time_filter_before_after",
            # "ssh_fingerprint",
            # "ttl_count",
            # "hsh"
            "banner",
            "service",
            "engine",
        ]
        if not include_tags:
            keywords.remove("tag")

        for i in range(0, len(docs), batch_size):
            # The reads below see the database before this pipeline. Coalesce
            # repeated UIDs so a later write cannot erase an earlier interval.
            by_uid = {}
            for document in docs[i : i + batch_size]:
                uid = document["uid"]
                if history := self.document_ptr_history(document):
                    document = dict(document, _ptr_seen=history)
                if uid in by_uid:
                    previous = by_uid[uid]
                    first_seen, last_seen = self.merged_seen_range(previous, document)
                    document = dict(
                        document, first_seen=first_seen, last_seen=last_seen
                    )
                    if previous.get("_ptr_seen"):
                        document["_ptr_seen"] = merge_ptr_history(
                            previous["_ptr_seen"], document.get("_ptr_seen", {})
                        )
                by_uid[uid] = document
            batch = list(by_uid.values())
            existing_pipe = self.r.pipeline(transaction=False)
            for doc in batch:
                existing_pipe.hgetall(f"doc:{doc['uid']}")
            existing_docs = existing_pipe.execute()

            existing_values_pipe = self.r.pipeline(transaction=False)
            for doc in batch:
                uid = doc["uid"]
                for field in keywords:
                    existing_values_pipe.smembers(f"{field}s:{uid}")
                if doc.get("_ptr_seen"):
                    existing_values_pipe.hgetall(f"ptr_seen:{uid}")
            existing_values = existing_values_pipe.execute()

            pipe = self.r.pipeline(transaction=False)
            existing_values_iter = iter(existing_values)
            for doc, existing in zip(batch, existing_docs):
                uid = doc["uid"]
                ip = doc["ip"]

                uid_key = f"doc:{uid}"
                first_seen, last_seen = self.merged_seen_range(existing, doc)

                # Set the "LastSeen/FirstSeen" Index
                if first_seen is not None and last_seen is not None:
                    pipe.zadd("last_seen_index", {uid: last_seen})
                    pipe.zadd("first_seen_index", {uid: first_seen})

                # Store hashset uid
                doc_mapping = {"ip": ip}
                if first_seen is not None and last_seen is not None:
                    doc_mapping["first_seen"] = str(first_seen)
                    doc_mapping["last_seen"] = str(last_seen)
                # Drop evidence stored by the former NSE marker feature.
                if "nse_marker" in existing:
                    pipe.hdel(uid_key, "nse_marker")
                pipe.hset(uid_key, mapping=doc_mapping)

                # Index IP
                pipe.sadd("all_ips", ip)  # Generic Spaces all IP
                pipe.sadd("all_uids", uid)  # Generic Space all UID's

                pipe.sadd(f"ip:{ip}", uid)  # Create a Set of many UID per IP
                pipe.set(
                    f"uid:{uid}", ip
                )  # Create a hash of One UID that give only one IP

                # Index network from 16 down to 24
                for mask in range(16, 25):
                    network = str(IPNetwork(f"{ip}/{mask}").network) + f"/{mask}"
                    pipe.sadd(f"net:{network}", uid)
                # Generic indexing for any othe keyword
                # uid = unique identifier for the entry
                for field in keywords:
                    previous_values = next(existing_values_iter, set()) or set()
                    values = doc.get(field, [])
                    if field == "engine":
                        values = values or []
                        if isinstance(values, str):
                            values = [values]
                        values = (
                            ["masscan"]
                            if any(str(v).strip().lower() == "masscan" for v in values)
                            else []
                        )
                    if (
                        field in {"engine", "nodata"}
                        and not values
                        and not previous_values
                    ):
                        # Sparse fields need a tombstone only to remove old values.
                        continue
                    for previous_value in previous_values:
                        if previous_value:
                            pipe.srem(f"{field}:{previous_value}", uid)
                    pipe.delete(f"{field}s:{uid}")
                    for value in normalized_field_values(values):
                        pipe.sadd(f"{field}:{value}", uid)
                        pipe.sadd(f"{field}s:{uid}", value)
                if doc.get("_ptr_seen"):
                    history = merge_ptr_history(
                        next(existing_values_iter), doc["_ptr_seen"]
                    )
                    queue_ptr_history(pipe, uid, ip, history)
            if include_tags:
                self._queue_tag_catalogue(pipe, batch)
            pipe.execute()

    def replace_field_values_batch(self, field, docs, batch_size=10000):
        """
        Replace one multi-value field index for existing documents.

        This is used for lightweight reindex operations such as recomputing
        tags without touching the rest of the stored Kvrocks document indexes.
        """
        field = str(field or "").strip()
        if not field:
            raise ValueError("Field name is required")

        for i in range(0, len(docs), batch_size):
            normalized_batch = []
            for doc in docs[i : i + batch_size]:
                uid = str(doc.get("uid") or "").strip()
                if not uid:
                    continue

                raw_values = doc.get(field, []) or []
                if not isinstance(raw_values, list):
                    raw_values = [raw_values]

                values = list(dict.fromkeys(normalized_field_values(raw_values)))

                normalized_batch.append({"uid": uid, field: values})
                if field == "engine":
                    normalized_batch[-1][field] = (
                        ["masscan"] if "masscan" in values else []
                    )

            if not normalized_batch:
                continue

            existing_pipe = self.r.pipeline(transaction=False)
            for doc in normalized_batch:
                existing_pipe.smembers(f"{field}s:{doc['uid']}")
            existing_values = existing_pipe.execute()

            pipe = self.r.pipeline(transaction=False)
            for doc, previous_values in zip(normalized_batch, existing_values):
                uid = doc["uid"]
                if field == "engine" and not doc[field] and not previous_values:
                    continue
                for value in previous_values or []:
                    if value:
                        pipe.srem(f"{field}:{value}", uid)

                pipe.delete(f"{field}s:{uid}")
                for value in doc[field]:
                    pipe.sadd(f"{field}:{value}", uid)
                    pipe.sadd(f"{field}s:{uid}", value)
            if field == "tag":
                self._queue_tag_catalogue(pipe, normalized_batch)
            pipe.execute()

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

    def _get_uids_for_prefix(self, key_prefix, value, scoped_uids=None):
        """Seek the literal field and value prefix in each visible generation."""
        if scoped_uids is not None and not scoped_uids:
            return set()
        prefix = f"{key_prefix}{value}"
        matches = set()
        for key in self.r.scan_iter(match=f"{self._escape_redis_glob(prefix)}*"):
            if not key.startswith(prefix):
                continue
            uids = self.r.smembers(key)
            matches.update(uids if scoped_uids is None else uids & scoped_uids)
        return matches

    def _match_small_substring_scope(self, field, value, uids):
        """Use per-UID values when managed coverage supports absence checks."""
        if (
            len(uids) > self.SCOPED_SUBSTRING_LIMIT
            or field not in self.SCOPED_SUBSTRING_FIELDS
        ):
            return None

        client = self.r
        if not isinstance(client, GenerationClient) or not client.chain()[0]:
            return None
        candidates = sorted(uids)
        pipe = client.pipeline(transaction=False)
        for uid in candidates:
            pipe.get(f"coverage:{uid}")
        if not all(pipe.execute()):
            return None

        for uid in candidates:
            pipe.smembers(f"{field}s:{uid}")
        matches = [
            (uid, indexed)
            for uid, values in zip(candidates, pipe.execute())
            for indexed in values
            if value in indexed
        ]
        if not matches:
            return set()

        # A stale value must not create a match. If an index pair disagrees,
        # the established value-to-UID lookup still decides the result.
        for uid, indexed in matches:
            pipe.sismember(f"{field}:{indexed}", uid)
        if not all(pipe.execute()):
            return None
        return {uid for uid, _ in matches}

    def _get_uids_for_substring(self, field, value, scoped_uids):
        """Match a substring using a bounded candidate scope or the value index."""
        if not scoped_uids:
            return set()
        local = self._match_small_substring_scope(field, value, scoped_uids)
        if local is not None:
            return local
        matches = set()
        for key in self.r.scan_iter(f"{field}:*"):
            if value in key.split(":", 1)[1]:
                matches.update(self.r.smembers(key).intersection(scoped_uids))
        return matches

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

        matching_uids = set()
        escaped_prefix = f"http_headval:{self._escape_redis_glob(header_name)}:"
        for key in self.r.scan_iter(match=f"{escaped_prefix}*"):
            if not key.startswith(key_prefix):
                continue
            indexed_value = key[len(key_prefix) :]
            if not self._modifier_matches(indexed_value, search_value, suffix):
                continue
            key_uids = set(self.r.smembers(key))
            if scoped_uids is not None:
                key_uids.intersection_update(scoped_uids)
            matching_uids.update(key_uids)
        return matching_uids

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
            matches = set()
            values = list(candidates)
            for offset in range(0, len(values), 5000):
                group = values[offset : offset + 5000]
                pipe = self.r.pipeline(transaction=False)
                for start in range(0, len(group), 500):
                    pipe.smismember("engine:masscan", group[start : start + 500])
                membership = chain.from_iterable(pipe.execute())
                matches.update(
                    uid for uid, present in zip(group, membership) if present
                )
        if engine == "masscan":
            return matches
        return candidates.difference(matches) if matches else candidates

    def get_uids_by_criteria(self, criteria: dict):
        """
        multi-criteria search:
        - Exact match: field:value
        - Prefix: field.bg or .begin:value
        - Substring: field.lk or .like:value
        - CIDR: net:<cidr>
        - Exact IP: ip:<value>

        Lookable is http_server, http_cookies, http_title, ip, net, port


        criteria example is
        {'http_title.like': ['ivanti', 'portal'], 'net': ['147.67.0.0/16'],
         'http_title.bg': ['ivanti'], 'http_cookie': ['JSESSIONID'], 'port': 80}


        The method used is the following.
        we get a first results, then and intersect with results of others keywords.

        1)   The inital results could be ip or cidr.
            This result is culumative, if 2 ip, or a ip or a cidr is given a "or" is done between them.
            to get the first results.

        2) If there are no ip or cidr, given.
            Then we look for the first exact match to get the inital list to intersect.

            2A) If there is no exact match.. then we get one query with modifier and we remove the modifier and do
            a scan_iter to get the initial results

        3 After that, for each remaining term, the results is intersected with the query...

        Need to be improved:
            DONOTSEARCH with port in 2B since every scan has obviously a PORT
            1 and 2 user with sscan
            Cache Results a couple of min ( hash query -> set + timeout).
        """

        if ptr_criteria := self._ptr_criteria(criteria):
            remaining = {
                key: value for key, value in criteria.items() if key not in ptr_criteria
            }
            scope = set(self.get_uids_by_criteria(remaining)) if remaining else None
            return self._filter_ptr_criteria(ptr_criteria, scope)

        if "engine" in criteria:
            remaining = {
                key: value for key, value in criteria.items() if key != "engine"
            }
            candidates = (
                set(self.get_uids_by_criteria(remaining)) if remaining else None
            )
            engines = criteria["engine"]
            for engine in engines if isinstance(engines, list) else [engines]:
                candidates = self.get_engine_uids(engine, candidates)
            return list(candidates or [])

        remaining_criteria = dict(criteria)  # dict with all the key to seach.

        if not remaining_criteria:
            return []

        partial_result = None  # The Result space that will be intersected.

        # 1) We manage IP first
        if "ip" in remaining_criteria:
            ip_vals = remaining_criteria.pop("ip")
            if not isinstance(ip_vals, list):
                ip_vals = [ip_vals]

            uids_ip = set()
            for ip in ip_vals:
                uids_ip.update(
                    self.r.smembers(f"ip:{ip}")
                )  # Adding to the partial results all the Give IP's.
            partial_result = uids_ip
            # print("ip result")
            # print(partial_result)

        # 1) We manage the CIDRS
        if "net" in remaining_criteria:
            net_vals = remaining_criteria.pop("net")
            if not isinstance(net_vals, list):
                net_vals = [net_vals]

            uids_net = set()
            # For each net required, add corresponding uid it to uid_nets
            for net_val in net_vals:
                uids_net.update(self._get_uids_for_net_value(net_val))

            if partial_result is None:
                partial_result = uids_net
            else:
                partial_result |= uids_net  # union with previous results

        # If the base seach is not there we create the basic set using one available exact match
        if partial_result is None:
            logger.debug("No IP/NET specified, get base UID")
            found_base = False
            for field, values in remaining_criteria.items():
                if not isinstance(values, list):
                    values = [values]
                for value_index, value in enumerate(values):
                    base_field, suffix = self._split_field_modifier(field)
                    if base_field == "http_headval":
                        uids = self._get_uids_for_http_headval(value, suffix)
                        if uids:
                            partial_result = set(uids)
                            remaining_values = (
                                values[:value_index] + values[value_index + 1 :]
                            )
                            if remaining_values:
                                remaining_criteria[field] = remaining_values
                            else:
                                remaining_criteria.pop(field)
                            found_base = True
                            break
                    elif suffix == "":
                        logger.debug(
                            "Generate partial result by Looking at %s", base_field
                        )
                        uids = self.r.smembers(f"{base_field}:{value}")
                        if uids:
                            partial_result = set(uids)
                            remaining_values = (
                                values[:value_index] + values[value_index + 1 :]
                            )
                            if remaining_values:
                                remaining_criteria[field] = remaining_values
                            else:
                                remaining_criteria.pop(field)
                            found_base = True
                            break
                if found_base:
                    break

                # 2A) fallback: if no base, scan first criterion remove the .modifier and do not pop
            if partial_result is None:
                logger.debug("No plein search, looking by any modifier")

                # avoid using port as search ( as is retrieve everything.)
                # if only port.modifier is given, it will still be used
                field = None
                for field, values in remaining_criteria.items():
                    if not field.startswith("port."):
                        break

                if field is None:
                    return []

                base_field, suffix = self._split_field_modifier(field)
                if base_field == "http_headval":
                    values = remaining_criteria.get(field, [])
                    if not isinstance(values, list):
                        values = [values]
                    partial_result = set()
                    for value in values:
                        partial_result.update(
                            self._get_uids_for_http_headval(value, suffix)
                        )
                    if not partial_result:
                        return []
                    remaining_criteria.pop(field)
                elif suffix in ("begin", "bg") and remaining_criteria[field]:
                    # The prefix itself supplies the initial UID set.
                    values = remaining_criteria.pop(field)
                    for value in values if isinstance(values, list) else [values]:
                        partial_result = self._get_uids_for_prefix(
                            f"{base_field}:", value, partial_result
                        )
                        if not partial_result:
                            return []
                else:
                    logger.debug(
                        "No usable criteria get uid list from Base field: %s",
                        base_field,
                    )
                    partial_result = set()
                    for key in self.r.scan_iter(match=f"{base_field}:*", count=1000):
                        partial_result.update(self.r.smembers(key))
                    if not partial_result:
                        return []

        if partial_result is None:
            return []

        # 3) Finally using the rest of criterais.
        for field, values in remaining_criteria.items():
            if not isinstance(values, list):
                values = [values]

            for value in values:
                base_field, suffix = self._split_field_modifier(field)

                if base_field == "http_headval":
                    partial_result = partial_result.intersection(
                        self._get_uids_for_http_headval(
                            value,
                            suffix,
                            scoped_uids=partial_result,
                        )
                    )
                    continue

                if suffix in ("begin", "bg"):
                    partial_result = self._get_uids_for_prefix(
                        f"{base_field}:", value, partial_result
                    )
                elif suffix in ("like", "lk"):
                    partial_result = self._get_uids_for_substring(
                        base_field, value, partial_result
                    )
                elif suffix in ("not", "nt"):
                    partial_result = set()
                else:
                    # exact match
                    uids = self.r.smembers(f"{base_field}:{value}")
                    partial_result = partial_result.intersection(uids)

        # return an list of UUIDs
        return list(partial_result or [])

    def get_uids_by_criteria_scoped(self, criteria: dict, scoped_uids):
        """
        Return UIDs matching criteria inside an already selected UID scope.
        """
        partial_result = set(scoped_uids or [])
        if not criteria or not partial_result:
            return []

        if ptr_criteria := self._ptr_criteria(criteria):
            remaining = {
                key: value for key, value in criteria.items() if key not in ptr_criteria
            }
            if remaining:
                partial_result = set(
                    self.get_uids_by_criteria_scoped(remaining, partial_result)
                )
            return self._filter_ptr_criteria(ptr_criteria, partial_result)

        if "engine" in criteria:
            remaining = {
                key: value for key, value in criteria.items() if key != "engine"
            }
            if remaining:
                partial_result = set(
                    self.get_uids_by_criteria_scoped(remaining, partial_result)
                )
            engines = criteria["engine"]
            for engine in engines if isinstance(engines, list) else [engines]:
                partial_result = self.get_engine_uids(engine, partial_result)
            return list(partial_result)

        remaining_criteria = dict(criteria)
        scoped_base = set()

        if "ip" in remaining_criteria:
            ip_vals = remaining_criteria.pop("ip")
            if not isinstance(ip_vals, list):
                ip_vals = [ip_vals]
            for ip in ip_vals:
                scoped_base.update(self.r.smembers(f"ip:{ip}"))

        if "net" in remaining_criteria:
            net_vals = remaining_criteria.pop("net")
            if not isinstance(net_vals, list):
                net_vals = [net_vals]
            for net_val in net_vals:
                scoped_base.update(
                    self._get_uids_for_net_value(net_val, partial_result)
                )

        if scoped_base:
            partial_result = partial_result.intersection(scoped_base)
            if not partial_result:
                return []
        elif "ip" in criteria or "net" in criteria:
            return []

        for field, values in remaining_criteria.items():
            if not isinstance(values, list):
                values = [values]

            for value in values:
                base_field, suffix = self._split_field_modifier(field)
                value_uids = set()

                if base_field == "http_headval":
                    value_uids.update(
                        self._get_uids_for_http_headval(
                            value,
                            suffix,
                            scoped_uids=partial_result,
                        )
                    )
                elif suffix in ("begin", "bg"):
                    value_uids = self._get_uids_for_prefix(
                        f"{base_field}:", value, partial_result
                    )
                elif suffix in ("like", "lk"):
                    value_uids = self._get_uids_for_substring(
                        base_field, value, partial_result
                    )
                elif suffix not in ("not", "nt"):
                    value_uids.update(
                        self.r.smembers(f"{base_field}:{value}").intersection(
                            partial_result
                        )
                    )

                partial_result = partial_result.intersection(value_uids)
                if not partial_result:
                    break
            if not partial_result:
                break

        return list(partial_result or [])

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
