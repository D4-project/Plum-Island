# Kvrocks Objects

Managed installations resolve these logical keys through pinned Kvrocks generations.
See [automatic indexing](automatic-indexing.md) for physical routing, journal/cutover
semantics and legacy maintenance limits.


Contributor reference: [search engine internals and change contract](sysinternal/search_engine.md).

Plum Island uses Kvrocks as the fast search index for parsed scan documents.
The full scan document remains in Meilisearch; Kvrocks stores compact reverse indexes that map searchable values to document UIDs.

This page documents the current key model used by `webapp/app/utils/kvrocks.py` and `tools/index_kvrocks.py`.

## Document identity

Plum stores one observation document per distinct port result. The scheduler
computes two values when it splits a scan report by port.

| Value | Inputs |
| --- | --- |
| `hsh256` | SHA-256 of the normalized port object, including its number and normalized response data |
| `uid` | UUIDv5 in the DNS namespace over the string `{ip}:{portid}:{hsh256}` |

The requested FQDN is host-level metadata in `body.hostnames` (`type=user`).
Changing only that field leaves both values unchanged. A change to hashed
port data, such as a different TLS certificate, can produce a new UID on the
same IP and port. See the [scheduler implementation](../webapp/app/scheduler.py).

**One UID has one pair of observation bounds.** Kvrocks stores the IP and
the earliest known `first_seen` and latest known `last_seen` in `doc:{uid}`.
The two date indexes mirror those same bounds in Unix epoch seconds.
The indexer accepts epoch seconds, epoch milliseconds and ISO timestamps.
Repeated or out-of-order observations extend the interval with the minimum
and maximum known timestamps.

For example, suppose `a.example.org` is observed at 10:00 UTC and
`b.example.org` at 11:00 UTC on the same day. If both observations have
the same IP, port and port hash, they share one UID with `first_seen` at
10:00 and `last_seen` at 11:00. Those two values alone cannot tell which
name was requested at either time.

Adding the requested hostname to the UID formula would give these two names
separate IDs. Migrating their dates accurately would require observations
that still identify the requested name and its timestamp.

## Core keys

| Key | Type | Value | Purpose |
| --- | ---- | ----- | ------- |
| `doc:{uid}` | hash | `ip`, `first_seen`, `last_seen` | Minimal per-document metadata used for rebuilds and date filtering |
| `uid:{uid}` | string | IP address | Fast UID to IP lookup |
| `all_uids` | set | UID | Count/list all indexed documents |
| `all_ips` | set | IP address | Count/list all indexed IPs |
| `ip:{ip}` | set | UID | Exact IP search |
| `first_seen_index` | sorted set | UID scored by `first_seen` | Date interval filtering |
| `last_seen_index` | sorted set | UID scored by `last_seen` | Date interval filtering |
| `ptr:<name>` | set | UID | Historical scanner PTR membership |
| `ptr_seen:<uid>` | hash | Normalized PTR name to latest observation time | History and removal of one document's PTR evidence |
| `ip_ptr_seen:<ip>` | sorted set | UID and PTR name pairs scored by observation time | PTR history and newest names across all retained UIDs for an IP |

Example:

```text
HSET doc:392f... ip 146.0.178.196 first_seen 1769069603 last_seen 1769069603
SET uid:392f... 146.0.178.196
SADD ip:146.0.178.196 392f...
ZADD first_seen_index 1769069603 392f...
ZADD last_seen_index 1769069603 392f...
```

## Network indexes

For every document IP, Plum indexes networks from `/16` to `/24`.

| Key | Type | Value | Purpose |
| --- | ---- | ----- | ------- |
| `net:{cidr}` | set | UID | Network search |

Example for `146.0.178.196`:

```text
net:146.0.0.0/16
net:146.0.128.0/17
net:146.0.128.0/18
net:146.0.160.0/19
net:146.0.176.0/20
net:146.0.176.0/21
net:146.0.176.0/22
net:146.0.178.0/23
net:146.0.178.0/24
```

Searches for masks outside `/16` to `/24` are resolved by selecting the closest indexed scope and filtering candidate UIDs by their `uid:{uid}` IP value.

## Generic field indexes

For each indexed field, Plum writes two sets:

| Key pattern | Type | Value | Purpose |
| ----------- | ---- | ----- | ------- |
| `{field}:{value}` | set | UID | Reverse index: find documents matching a value |
| `{field}s:{uid}` | set | value | Forward index: list values stored for one document |

Example:

```text
SADD http_title:vault 392f...
SADD http_titles:392f... vault
```

All generic indexed values are lowercased before they are written to Kvrocks.

Current generic fields:

| Field | Exact | Prefix/substring search | Notes |
| ----- | ----- | ----------------------- | ----- |
| `fqdn` | yes | yes | Fully qualified domain names found during parsing/enrichment |
| `fqdn_requested` | yes | yes | FQDN submitted to the scanner |
| `host` | yes | yes | Host/subdomain part |
| `domain` | yes | yes | Parsed registered domain |
| `domain_requested` | yes | yes | Requested domain |
| `tld` | yes | yes | pyfaup public suffix (may contain multiple labels, e.g. `co.uk`) |
| `tag` | yes | no | Computed tags, e.g. `product:gitlab` |
| `port` | yes | no | Open port as string |
| `port_protocol` | yes | no | Open protocol/port pair, e.g. `tcp/443` or `udp/53`; used by InfoIP |
| `http_title` | yes | yes | HTML title |
| `http_favicon_path` | yes | yes | Favicon path/source |
| `http_favicon_mmhash` | yes | no | Favicon MurmurHash/mmh3 value |
| `http_favicon_md5` | yes | no | Favicon MD5 |
| `http_favicon_sha256` | yes | no | Favicon SHA-256 |
| `http_cookiename` | yes | yes | HTTP cookie names |
| `http_etag` | yes | yes | HTTP ETag values |
| `http_header` | yes | yes | Configured HTTP header name presence |
| `http_headval` | yes | value only | Configured HTTP header value stored as `header:value` |
| `http_server` | yes | yes | HTTP Server header |
| `x509_issuer` | yes | yes | Serialized issuer DN when structured attributes are available |
| `x509_issuer_cn` | yes | yes | TLS issuer common name |
| `x509_md5` | yes | no | TLS certificate MD5 |
| `x509_sha1` | yes | no | TLS certificate SHA-1 |
| `x509_sha256` | yes | no | TLS certificate SHA-256 |
| `x509_subject` | yes | yes | Serialized subject DN when structured attributes are available |
| `x509_subject_cn` | yes | yes | TLS subject common name |
| `x509_san` | yes | yes | TLS SAN values |
| `banner` | yes | yes | Service banner |

`http_header` and `http_headval` are populated only from the configured `collected_headers` rows. Header names and values are lowercased before ingestion. `http_headval` keeps the header name exact and applies prefix/substring matching only to the value through queries such as `http_headval:x-powered-by.lk:php`.

The certificate CN/DN split is applied by `prepare_kvrocks_document()` after
`parse_json()`, before indexing. Existing CN-only rules/report queries and old
indexes need a coordinated [certificate migration](../migration_full_cert.md).
Raw Meilisearch documents remain unchanged. Without structured DN attributes,
the parsed fallback value is retained; a rebuild cannot recover absent source data.

## Tag-specific updates

`tag_catalogue` is a set of observed canonical tag values (for example
`product:nginx`), maintained by both document ingestion and tag-only replacement.
One deduplicated `SADD` per nonempty tagged batch makes replay safe. It contains
candidates, not counters or UID lists; `SCARD tag:{value}` remains authoritative.
The search helper reads candidate names and positive counts in pipelines of at
most 500 commands, with a 60-second per-worker cache. It never scans keys or
loads reverse UID sets while displaying the catalogue.

Retagged/deleted values may remain as zero-count candidates; readers do not prune
them, avoiding races with concurrent writers. Full tag flush/rebuild clears the
set; rebuilds preserving tags keep it. Normal retries repair an interrupted
batch; the explicit [backfill tool](tools.md#backfill_tag_cataloguepy) can reseed
existing or incomplete catalogues without a full reindex. No extra counters
require reconciliation. The catalogue is global, independent of search dates.

Tag reindexing does not rebuild the whole Kvrocks index.
`tools/tag_mgmt.py reindex` uses `replace_field_values_batch("tag", docs)` to replace only:

```text
tag:{value}
tags:{uid}
```

For each UID:

1. read existing `tags:{uid}`
2. remove the UID from each old `tag:{value}`
3. delete `tags:{uid}`
4. write the new `tag:{value}` and `tags:{uid}` sets

The `--flush` option removes all keys matching:

```text
tag:*
tags:*
```

It also deletes `tag_catalogue`. Single-tag removal leaves its candidate in place;
the zero reverse count hides it after the web cache expires.

## Date filtering

Full search and exports apply date filtering by intersecting two sorted-set queries:

```text
last_seen_index >= from_ts
first_seen_index <= to_ts
```

This selects documents whose observation interval overlaps the requested search interval.

Initial UI page discovery instead selects each backward `last_seen` window with:

```text
ZRANGEBYSCORE last_seen_index from_ts to_ts
```

## Query behavior

Exact search reads:

```text
SMEMBERS {field}:{value}
```

- `field.bg:value` or `field.begin:value` seeks matching keys with
  `SCAN MATCH {field}:{escaped-value}*`. Plum checks the literal prefix before
  reading matching UID sets.
- `field.lk:value` or `field.like:value` tests whether a value contains the
  requested text. Covered scopes can use paired `{field}s:{uid}` values for
  titles, servers, banners, requested names and certificate subjects or issuers.
  The fallback scans `{field}:*` and rejects unrelated keys before ownership checks.
  See [search internals](sysinternal/search_engine.md) for coverage checks and limits.

The result set is built by intersecting fields inside one query group.
`OR` queries are evaluated as separate groups and unioned by the caller.

Standalone `NOT field:value` subtracts matching UIDs from its positive AND group
before the OR union. For example, router UIDs minus MikroTik UIDs implements
`tag:type:router AND NOT tag:vendor:mikrotik`. Exclusions reuse existing indexes;
they do not create new keys. The view layer handles the compiled negation marker,
and passes ordinary field criteria plus the remaining UID scope to the indexer.

## Rebuild behavior

`tools/index_kvrocks.py --rebuild` deletes known Plum keys before reimporting dumped Meilisearch JSON documents.
`tools/index_kvrocks.py --rebuild-from-meili` performs the same clean rebuild but streams source documents directly from Meilisearch, without using `tools/meili_dump`.
`--retag` can be added to either rebuild mode to clean tag indexes and recompute tags from all active Tag Rules.

Deleted fixed keys:

```text
all_ips
all_uids
first_seen_index
last_seen_index
```

Deleted pattern keys:

```text
uid:*
ip:*
{field}:*
{field}s:*
```

for every generic field listed above. Without `--retag`, `tag:*` and `tags:*` are skipped so existing tag indexes are preserved. With `--retag`, tag keys are deleted and rebuilt from the parsed active Tag Rules.

The standard rebuild preserves `doc:{uid}` hashes in place. During reimport,
`add_documents_batch()` reads each existing hash and merges the earliest known
`first_seen` and latest known `last_seen`, then rebuilds their sorted-set indexes.
No global in-memory timestamp snapshot is needed. Metadata hashes for UIDs absent
from the rebuild source remain, but their rebuilt search indexes are not restored.

`tools/reimport_port_dump.py` is a different, full-replacement operation: it
deletes `doc:*` and restores history from the dump's `.time` companions. Before
replacing either backend, it requires complete valid `first_seen` and `last_seen`
for every input document. Missing or invalid companions abort the import unless
`--allow-history-loss` explicitly permits fallback to JSON scan dates. The loaded
history is associated with JSON document IDs and reused during the rebuild.
`--skip-kvrocks` does not require these companions because it leaves Kvrocks intact.

During indexing, progress output includes processed/indexed counts, the total document count when known, and a percentage. `--rebuild-from-meili` gets the total from Meilisearch; dump-based imports count JSON files in the input directory. Parsing uses multiprocessing by default with CPU count minus one worker; `--workers 1` disables multiprocessing.

Ctrl+C requests a graceful stop. The current parsed pending batch is flushed to Kvrocks, then the tool exits with status `130`. A second Ctrl+C forces an immediate stop.

`first_seen` is the only timestamp that cannot be fully reconstructed from the source Meilisearch/Nmap documents. The parser can recover `last_seen` from the scan document end time, but the first observation time is accumulated state in Kvrocks.

To persist that state outside Kvrocks before a rebuild, export it:

```bash
.venv/bin/python tools/first_seen_csv.py --export first_seen.csv
```

After rebuilding, restore it:

```bash
.venv/bin/python tools/first_seen_csv.py --import first_seen.csv
```

The export reads from `IN_KVROCKS_HOST` / `IN_KVROCKS_PORT`.
The import writes to `OUT_KVROCKS_HOST` / `OUT_KVROCKS_PORT`.
Import updates `doc:{uid}.first_seen` and `first_seen_index`; it does not overwrite `last_seen`.

## Dumping indexed values

Use `tools/dump_object.py` to list distinct indexed values for one field:

```bash
.venv/bin/python tools/dump_object.py http_title
.venv/bin/python tools/dump_object.py http_server
.venv/bin/python tools/dump_object.py http_header
.venv/bin/python tools/dump_object.py http_headval:x-powered-by
.venv/bin/python tools/dump_object.py tag
```

List dumpable fields:

```bash
.venv/bin/python tools/dump_object.py --list-dumpable
```

Output format:

```text
count,value
```

`count` is the cardinality of `{field}:{value}`, i.e. the number of UIDs currently attached to that value.

The search candidate planner reuses `SCARD` on these reverse sets to order exact
predicates and estimate indexed CIDR scopes. These are per-value counts, not one
count per field type or a new stored statistics object. Counts are global (not
date-scoped). They guide term ordering and the choice between reading a set
and probing the surviving UIDs with `SMISMEMBER`. Modifiers have
unknown estimates; `/24` parent counts bound narrower CIDRs. No schema migration,
new counter maintenance or index rebuild is needed. See
[candidate planning](sysinternal/search_engine.md#candidate-planning-254).

## Notes on the old store document

Older raw MONITOR captures are not a source of truth for the current schema.
Use this Markdown page for the maintained object model.
