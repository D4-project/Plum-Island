"""Maintain capture metadata and its forward and reverse Kvrocks indexes."""

import json
from datetime import datetime, timezone

from netaddr import IPNetwork

try:
    from . import requested_history
    from .mutils import normalized_field_values
    from .ptr_index import merge_ptr_history, queue_ptr_history
    from .timeutils import utcnow_iso
except ImportError:
    import requested_history
    from mutils import normalized_field_values
    from ptr_index import merge_ptr_history, queue_ptr_history
    from timeutils import utcnow_iso


DOCUMENT_FIELDS = (
    "net",
    "fqdn",
    "fqdn_requested",
    "host",
    "domain",
    "domain_requested",
    "tld",
    "tag",
    "port",
    "port_protocol",
    "nodata",
    "http_title",
    "http_favicon_path",
    "http_favicon_mmhash",
    "http_favicon_md5",
    "http_favicon_sha256",
    "http_cookiename",
    "http_etag",
    "http_header",
    "http_headval",
    "http_server",
    "x509_issuer",
    "x509_issuer_cn",
    "x509_md5",
    "x509_sha1",
    "x509_sha256",
    "x509_subject",
    "x509_subject_cn",
    "x509_san",
    "banner",
    "service",
    "engine",
)


def _queue_field_replacement(pipe, field, uid, previous_values, values):
    """Replace one UID's memberships in both directions of the field index."""
    for value in previous_values or ():
        if value:
            pipe.srem(f"{field}:{value}", uid)
    pipe.delete(f"{field}s:{uid}")
    for value in values:
        pipe.sadd(f"{field}:{value}", uid)
        pipe.sadd(f"{field}s:{uid}", value)


def _replacement_rows(documents, field):
    """Normalize and deduplicate maintenance input in its original order."""
    rows = []
    for document in documents:
        uid = str(document.get("uid") or "").strip()
        if not uid:
            continue
        raw = document.get(field, []) or []
        values = list(
            dict.fromkeys(
                normalized_field_values(raw if isinstance(raw, list) else [raw])
            )
        )
        if field == "engine":
            values = ["masscan"] if "masscan" in values else []
        rows.append({"uid": uid, field: values})
    return rows


class KvrocksDocumentIndex:
    """Document indexing operations for an indexer with a Kvrocks client."""

    TAG_CATALOGUE_KEY = "tag_catalogue"

    @staticmethod
    def now_rfc():
        """Return the current UTC time in the index timestamp format."""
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

    @classmethod
    def requested_groups(cls, document):
        if "_requested_at" in document:
            first = last = document["_requested_at"]
        else:
            first, last = document.get("first_seen"), document.get("last_seen")
        return requested_history.observation(
            document, cls.normalize_seen_range(first, last)
        )

    def _queue_tag_catalogue(self, pipe, docs):
        """Register distinct batch tags once, after their reverse-index writes."""
        values = {tag.lower() for doc in docs for tag in doc.get("tag", []) if tag}
        if values:
            pipe.sadd(self.TAG_CATALOGUE_KEY, *sorted(values))

    def _merge_batch_observations(self, documents):
        """Keep the last payload for each UID and accumulate its observation dates."""
        by_uid = {}
        for document in documents:
            uid = document["uid"]
            if history := self.document_ptr_history(document):
                document = dict(document, _ptr_seen=history)
            groups = self.requested_groups(document)
            document = dict(document, _requested_history=groups)
            if uid in by_uid:
                previous = by_uid[uid]
                document["_requested_history"] = requested_history.merge(
                    previous["_requested_history"], groups
                )
                first, last = self.merged_seen_range(previous, document)
                document = dict(document, first_seen=first, last_seen=last)
                if previous.get("_ptr_seen"):
                    document["_ptr_seen"] = merge_ptr_history(
                        previous["_ptr_seen"], document.get("_ptr_seen", {})
                    )
            by_uid[uid] = document
        return list(by_uid.values())

    def _read_existing_batch(self, batch, fields):
        """Read document metadata and field values before queuing any writes."""
        metadata = self.r.pipeline(transaction=False)
        for document in batch:
            metadata.hgetall(f"doc:{document['uid']}")
        existing_docs = metadata.execute()

        pipe = self.r.pipeline(transaction=False)
        for document in batch:
            uid = document["uid"]
            pipe.get(f"uid:{uid}")
            pipe.get(f"requested_history:{uid}")
            for field in fields:
                pipe.smembers(f"{field}s:{uid}")
            if document.get("_ptr_seen"):
                pipe.hgetall(f"ptr_seen:{uid}")
        return existing_docs, iter(pipe.execute())

    def _queue_document_metadata(self, pipe, document, existing):
        """Queue observation dates, document metadata and address memberships."""
        uid = document["uid"]
        ip = document["ip"]
        key = f"doc:{uid}"
        mapping = {"ip": ip}
        first, last = self.merged_seen_range(existing, document)
        if first is not None and last is not None:
            pipe.zadd("last_seen_index", {uid: last})
            pipe.zadd("first_seen_index", {uid: first})
            mapping.update(first_seen=str(first), last_seen=str(last))
        if "nse_marker" in existing:
            pipe.hdel(key, "nse_marker")
        pipe.hset(key, mapping=mapping)
        pipe.sadd("all_ips", ip)
        pipe.sadd("all_uids", uid)
        pipe.sadd(f"ip:{ip}", uid)
        pipe.set(f"uid:{uid}", ip)
        for mask in range(16, 25):
            network = IPNetwork(f"{ip}/{mask}").network
            pipe.sadd(f"net:{network}/{mask}", uid)

    @staticmethod
    def _queue_document_fields(pipe, document, fields, existing_values, existing):
        """Queue parsed field memberships and any history for this observation."""
        uid = document["uid"]
        indexed_ip = next(existing_values)
        stored = next(existing_values)
        old_values = {field: next(existing_values) for field in fields}
        history = json.loads(stored) if stored else {}
        if not stored and indexed_ip and existing:
            # The last name is known in a legacy index. Its global first_seen
            # might belong to a different virtual host.
            history = requested_history.observation(old_values, (None, None))
        incoming = document["_requested_history"]
        if document.get("_replace_requested_history"):
            obsolete = history.keys() - incoming.keys()
            if obsolete:
                pipe.zrem(
                    requested_history.TIMELINE, *(f"{uid}|{key}" for key in obsolete)
                )
            history = incoming
        else:
            history = requested_history.merge(history, incoming)
        requested_values = requested_history.members(history)
        requested_history.queue_history(
            pipe,
            uid,
            history,
            KvrocksDocumentIndex.merged_seen_range(existing, document),
        )
        for field in fields:
            previous = old_values[field]
            values = document.get(field, [])
            if field in requested_history.FIELDS and history:
                values = requested_values[field]
            if field == "engine":
                values = values or []
                if isinstance(values, str):
                    values = [values]
                values = (
                    ["masscan"]
                    if any(str(value).strip().lower() == "masscan" for value in values)
                    else []
                )
            if field in {"engine", "nodata"} and not values and not previous:
                continue
            _queue_field_replacement(
                pipe, field, uid, previous, normalized_field_values(values)
            )
        if document.get("_ptr_seen"):
            history = merge_ptr_history(next(existing_values), document["_ptr_seen"])
            queue_ptr_history(pipe, uid, document["ip"], history)

    def add_documents_batch(self, docs, batch_size=10000, include_tags=True):
        """Index parsed documents in bounded batches, preserving observation history."""
        fields = (
            DOCUMENT_FIELDS
            if include_tags
            else tuple(field for field in DOCUMENT_FIELDS if field != "tag")
        )
        for offset in range(0, len(docs), batch_size):
            batch = self._merge_batch_observations(docs[offset : offset + batch_size])
            existing_docs, existing_values = self._read_existing_batch(batch, fields)
            pipe = self.r.pipeline(transaction=False)
            for document, existing in zip(batch, existing_docs):
                self._queue_document_metadata(pipe, document, existing)
                self._queue_document_fields(
                    pipe, document, fields, existing_values, existing
                )
            if include_tags:
                self._queue_tag_catalogue(pipe, batch)
            pipe.execute()

    def replace_field_values_batch(self, field, docs, batch_size=10000):
        """Replace one multi-value field while keeping the rest of the index."""
        field = str(field or "").strip()
        if not field:
            raise ValueError("Field name is required")

        for offset in range(0, len(docs), batch_size):
            batch = _replacement_rows(docs[offset : offset + batch_size], field)
            if batch:
                self._replace_field_batch(field, batch)

    def _replace_field_batch(self, field, batch):
        """Read the previous values and queue a replacement for each UID."""
        existing = self.r.pipeline(transaction=False)
        for document in batch:
            existing.smembers(f"{field}s:{document['uid']}")
        previous_values = existing.execute()
        pipe = self.r.pipeline(transaction=False)
        for document, previous in zip(batch, previous_values):
            values = document[field]
            if field == "engine" and not values and not previous:
                continue
            _queue_field_replacement(pipe, field, document["uid"], previous, values)
        if field == "tag":
            self._queue_tag_catalogue(pipe, batch)
        pipe.execute()
