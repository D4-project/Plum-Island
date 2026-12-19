# Search engine: implementation and change contract

Managed installations resolve these logical keys through pinned Kvrocks generations.
See [automatic indexing](../automatic-indexing.md) for physical routing, journal/cutover
semantics and legacy maintenance limits.


Read this guide before modifying search parsing, Kvrocks reads/indexes, search
pagination, exports, or tag matching. Update it in the same change when the
documented behavior changes. Search matching loops were restored to commit
`66dfbb2` after the #161 performance regression described below. Subsequent
request diagnostics and scoped timestamp reads are documented here.

Related references: [key schema](../kvrocks_objects.md), [user search syntax](../search.md),
[tag rules](https://github.com/D4-project/Plum-Antibodies/blob/main/documentation/tagging.md),
and [repository instructions](../../AGENT.md).
Function names below are navigation anchors; line numbers drift as code changes.

## Sparse scanner provenance

nmap2json 2611.4 emits `engine: masscan` only for Masscan host reports. It adds
no engine field to Nmap reports and excludes this host metadata from content
hashes. Island interprets missing engine metadata as Nmap without inferring a
scanner from ports, banners or service names.

Kvrocks physically stores only `engine:masscan` (UID set) and `engines:<uid>`
(the Masscan reverse membership). There is no `engine:nmap` index or per-UID Nmap
marker, including no empty copy-on-write tombstone for an unmarked Nmap ingestion.
Normalized parser/rule documents may expose the logical value `engine: [nmap]`;
this does not create physical Nmap memberships.

The planner must not treat an absent `engine:nmap` key as a zero-cardinality
predicate. `get_engine_uids` implements Nmap as candidates minus Masscan, applying
selective positive predicates first. It uses the Masscan set or bounded membership
pipelines inside an existing scope. A standalone Nmap search still needs the
whole candidate population and can be expensive on a large installation.

This design avoids backfilling and storing two million redundant Nmap markers.
No engine-specific migration, reimport or history rewrite is needed or performed.
An old Masscan report without a marker is intentionally treated as Nmap. New
ingestion uses the explicit report metadata; replacing a retained document with
an unmarked Nmap observation removes its previous Masscan membership.

## Where structured search runs

Update this table when adding a caller or changing its time window, result
identity, or stopping condition. To audit callers, search the tree for
`execute_search_page`, `execute_search(`, `CandidatePlanner`,
`observation_batches` and `first_scan_candidate`.

| Caller | Entry point | Output and stopping condition |
| --- | --- | --- |
| Search Scans and target detail results | `KVSearchView.query` → `execute_search_page` | Distinct IP rows and matching UIDs, one adaptive last-seen window per page |
| Discovery API / Virion | `DiscoveryApi.search` → `_search_page` → `execute_search_page` | Same page, synchronous or owner-scoped asynchronous retrieval with a signed continuation |
| Discovery totals | `DiscoveryApi.count` → `discovery_count.count_ips` | Scalar distinct IP count over the last-seen window. Stops at an explicit result cap |
| Search exports (JSON, IPs, resolved targets) | `KVSearchView.export` and export workers → `execute_search` | Full interval-overlap results subject to the query’s result cap |
| Report previews and scheduled reports | `_build_report`, `_build_due_report` → `execute_search` | Results in the report interval and, when requested, its comparison interval |
| Filtered profile validation (GUI and API) | `validate_profile_search_query` → `first_scan_candidate` / `filtered_candidates` | First eligible configured target, or a preview of up to five target–port pairs |
| Filtered profile cycle | `task_prepare_filtered_scans` → `prepare_cycle` → `chronological_observation_batches` | Frozen last-seen window. Selected configured IPs or requested FQDNs and their matching ports are checkpointed in `FilteredWorkStore` |

The scheduler already runs filtered profile preparation asynchronously and
resumes from a timestamp and tie offset. Discovery's cursor tracks IP rows
already returned to one authenticated reader. Substituting that page for a
cycle checkpoint would lose target and port identity. Monitoring can use
common concepts such as batches examined, current stage and elapsed time.
Free-text token search queries Meilisearch. Ingestion evaluates tag rules
against individual documents in memory.

## Ownership and data flow

The read-only [Discovery API v1](../discovery.md) in `app/discovery_api.py`
serves the separate Plum-Virion MCP repository. Structured search directly
reuses `execute_search_page`; token search uses the existing Meilisearch client.
IP JSON and HTML share `IPDetailView.observation_scope`, preserving hostname
groups. The parser's field list is exposed by `KVSearchView.search_keywords`
and reused by its validator and deployed API help. No matching/index changes
are introduced. Signed API cursors bind resolved dates, query, seen IPs and
principal, without using the browser's mutable search-session state. Each API
operation has its own FAB `@protect()` permission; JSON errors are bounded and
backend details redacted. See the contract for budgets and date-scope differences.

| Component | Responsibility |
| --- | --- |
| [result_parser.py](../../webapp/app/utils/result_parser.py), `parse_json` | Public parser: produce UID, IP, timestamps and base fields; historical certificate-name fields remain CNs |
| Same module, `prepare_kvrocks_document` | Enrich a parsed copy with certificate CN/DN fields and protocol/port pairs; recompute tags when rules are supplied |
| [kvrocks.py](../../webapp/app/utils/kvrocks.py), `KVrocksIndexer` | Write/read reverse indexes; return matching UID sets and metadata |
| [views.py](../../webapp/app/views.py), `KVSearchView` | Parse queries, evaluate OR groups, select time scopes, group by IP, paginate and export |
| [search_kvrocks.html](../../webapp/app/templates/search_kvrocks.html) | Collect dates, fetch adaptive pages, render IPs, request history/tags |
| [show_targetsview.html](../../webapp/app/templates/show_targetsview.html) | Query a target from its oldest displayed scan through now; render target results and request tags |
| [ip_tag_enrichment.js](../../webapp/app/static/js/ip_tag_enrichment.js) | Shared asynchronous, batched tag retrieval for structured search and target results |
| [tagrules.py](../../webapp/app/utils/tagrules.py) | Compile queries and evaluate rules against parsed documents in memory |

```mermaid
flowchart TD
    Q[Query and dates] --> P[Parse AND groups separated by OR]
    P --> F[Full search: evaluate groups]
    P --> W[Page search: choose last_seen UID window]
    W --> S[Evaluate groups inside window]
    F --> T[Intersect with interval-overlap UIDs]
    S --> I[Group UIDs by IP]
    T --> I
    I --> E[Full export]
    I --> U[Page limit and cursor]
    U --> H[Expand displayed IP history]
```

Meilisearch stores full scan documents and serves the separate Token Search UI.
Kvrocks stores the structured search indexes. SQLite stores application state and
rule definitions. Do not route structured filters through Meilisearch as a fallback.

### Preparing the indexed document

Plum derives the observation UID from the IP, port number and normalized port
hash. Several requested FQDNs can therefore share one UID and its single
`first_seen` / `last_seen` pair. See [Document identity](../kvrocks_objects.md#document-identity).

The response TTL can vary widely as network routes and hop counts change,
even for the same service. For Nmap and Masscan, nmap2json excludes nonzero
`reason_ttl` from the port and host hash inputs. A TTL of zero stays in the
input to preserve the hashes of existing reports with that value. The original
TTL remains in the report and can still be displayed on the IP page.

The scheduler and `tools/index_kvrocks.py` use this sequence:

```text
raw port document -> parse_json -> prepare_kvrocks_document -> add_documents_batch
```

`parse_json()` can return `None` for non-external IPs; callers skip those documents.
It retains the public parser's historical CN values in `x509_issuer` and
`x509_subject`. `prepare_kvrocks_document(raw_doc, parsed_doc, tag_rules=...)`
copies the parsed dictionary; raw Meilisearch JSON and public parser output are
not rewritten. The prepared copy adds `x509_issuer_cn` / `x509_subject_cn`,
replaces the historical fields with serialized DNs when structured attributes
exist, and adds `port_protocol` values such as `tcp/443` for InfoIP. When no DN
can be constructed, existing parsed values are retained; do not assume every
legacy value is a complete DN.

When `tag_rules` is supplied, preparation discards previously computed tags,
evaluates those rules against the enriched copy and preserves TLS classification.
The indexer lowercases values and merges timestamp bounds. The tag-only reindex
instead reads existing Kvrocks fields: it cannot manufacture missing certificate
attributes. New index writers must use the preparation step, not just the public
parser. See the [certificate migration](../../migration_full_cert.md) before
rebuilding old indexes or converting existing rules/report queries.

YAML tag rules can also match raw port NSE output with `nse.body`. The parser
reads the text from the full report for rule evaluation. Kvrocks indexes the
assigned tags. When an edited rule needs this text, the reconciler reloads each
candidate's full document from Meilisearch, which can make the background update
slow. Indexed criteria in the same rule branch can restrict the number of reads.
See [NSE output in tag rules](../scanning.md#nse-output-in-tag-rules).

The unit of matching is a document UID, not an IP. Group by IP only after evaluating
the query. Two different UIDs for the same IP must not jointly satisfy an AND query.
Do not introduce new port-level correlation into this UID-based engine as part of
a read optimization; inspect the parser's document shape for a separate such change.

## Storage invariants

- `{field}:{value}` is a set of UIDs, used for matching.
- `{field}s:{uid}` is a set of values, used to inspect one document. For example,
  `http_title:vault` and `http_titles:<uid>` have opposite directions.
- Generic indexed values are lowercased. `_get_matching_uids` also lowercases
  criteria before invoking the indexer. Direct indexer callers must respect that
  convention; generic matching itself does not lowercase every argument.
- `uid:{uid}` maps UID to IP; `doc:{uid}` carries `ip`, `first_seen`, `last_seen`.
- Sorted sets `first_seen_index` and `last_seen_index` store epoch-second scores.
- Tags use `tag:product:nginx` for reverse lookup and `tags:{uid}` for document
  values. Raw Meilisearch documents do not carry computed tags.
- Indexed networks cover IPv4 `/16` through `/24`. `_get_uids_for_net_value`
  expands wider queries into `/16` scopes or uses a `/24` parent for narrower
  queries, then checks candidate IPs for masks outside the indexed range.

A read-only optimization requires no migration or rebuild. Adding a searchable
field requires coordinated parser output, index keyword registration, parser
acceptance and user documentation; existing data may then require reindexing.
Never change `first_seen` or rebuild indexes merely to optimize reads.

Standard `index_kvrocks.py` rebuilds preserve `doc:{uid}` hashes and merge their
bounds while rebuilding search indexes. Full replacement with
`reimport_port_dump.py` instead removes those hashes: it validates dump `.time`
history before either backend is modified, then restores that loaded history
under the JSON document IDs. See [rebuild behavior](../kvrocks_objects.md#rebuild-behavior).

Incremental reparsing inherits identical capture fields and dates from the
parent generation. It updates both directions of changed tag memberships, rule
contributions and coverage. Parent changes during a batch and existing staging
writes use the full writer. See [automatic indexing](../automatic-indexing.md).

## Parsing and field matching

Report saves call `utils/report_query.validate_report_query` from the query form
validator and ReportsView pre-add/pre-update hooks. It reuses `parse_query` and
the since-directive validator without `execute_search` or backend access. It adds
report-only checks for empty values, malformed explicit AND, typed IP/CIDR/port
values and rejects modifiers on those three typed fields. Other parser modifier
acceptance and interactive matching remain unchanged. Tag values use the shared
Plum-Antibodies validator; canonicalized tag terms are safely re-quoted before
storage when normalization changes them. No tag-existence lookup is performed.
Invalid forms retain their text and cannot populate the model; hook validation
precedes schedule normalization. Existing reports are not migrated automatically.

The search-page helper toggle is presentation-only. `KVSearchView.search` loads
`_collect_tag_catalogue` from Kvrocks's observed `tag_catalogue` candidate set:
five namespace groups, deduplicated/sorted tags with positive `SCARD tag:{value}`.
Membership reads retrieve tag names only; counts use non-transactional pipelines
of at most 500 commands. No UID memberships, SQL rule reads or keyspace scans
are used. A monotonic 60-second cache per worker/backend and a refresh lock bound
repeat work. Cache expiry requires a page reload; current query/dates do not
scope this global catalogue. Ingestion and tag-only replacement add distinct
batch tags in one idempotent SADD. The explicit `backfill_tag_catalogue.py` tool
seeds existing indexes without loading UID lists. Removed tags remain harmless
candidates, filtered by zero cardinality; readers never prune candidates, avoiding
a race with ingestion. Full tag flush/rebuild clears the catalogue; rebuilds
preserving tag indexes retain it. The existing search
route permission covers the catalogue; no extra endpoint or rule-admin access is
introduced. A catalogue backend failure renders an unavailable message without removing keyword
help. Jinja escapes labels and query terms; `shlex.quote` preserves literal tag
values in complete `tag:` terms. Browser toggling issues no requests and does not
submit or reset the query, dates, result state or pagination.

Autocomplete reads up to 4,096 distinct indexed `tag:*` values and merges active
SQL rule tags. The Kvrocks scan resolves generation ownership in batches of up
to 1,000 candidate keys. Matching and ranking by the typed fragment happen after
the merge. Discovery API `tags` lists configured active rule tags, including
namespaces outside the five UI columns.

`parse_query` delegates to `utils/search_query.py`: a quote-aware tokenizer splits
unquoted parentheses, with `shlex` decoding literal tokens. The compiler calls
`_parse_query_group_with_not` and the existing field validator `parse_query_group`.
Explicit AND is optional and binds more tightly than OR. One grouping level is
supported; sibling groups are allowed, nesting and `NOT (group)` are rejected.
Literal parentheses must be quoted or escaped. Invalid/dangling AND is now rejected
in search as well as report forms. Repeated fields remain lists, not overwritten.
Flat queries retain their list-of-dictionaries representation. Grouped queries use
immutable `Expression` nodes (`all`, `any`, `criteria`), not distributed OR products.
`iter_criteria` traverses leaves for report validation and header dependencies;
`map_criteria` normalizes leaves. Tag matching evaluates the same Boolean tree.

Examples after parsing:

```text
http_server.lk:nginx port:443 OR http_title.bg:welcome
=> [{"http_server.lk": ["nginx"], "port": ["443"]},
    {"http_title.bg": ["welcome"]}]

http_headval:x-powered-by.lk:php
=> [{"http_headval.lk": ["x-powered-by:php"]}]
```

For exact terms, the planner compares the global posting size with the surviving
UID count. It probes a larger posting using `SMISMEMBER` in chunks of 500 UIDs,
up to ten chunks per pipeline. Otherwise it reads the set with `SMEMBERS`.
[Posting reads](../../webapp/app/utils/search_postings.py) use the pinned
generation throughout the request. Repeated exact terms use the root scope
so later OR branches can reuse their results safely.

Generic `.like`/`.lk` uses literal substring matching. For a managed scope of up
to 2,048 candidates, the planner can read paired values in batches of 128 for
`http_title`, `http_server`, `banner`, `fqdn_requested`, `x509_subject`,
`x509_issuer` and their two certificate CN fields. A coverage link must exist
for every UID. The original small-scope matcher verifies positives. Certificate
reads, larger scopes and scopes narrowed by another term additionally require
nonempty per-UID values and verify each against the forward posting. A missing
link or inconsistent pair triggers a forward lookup for the whole predicate.
The limited requested-name path retains its separate history handling.

The forward fallback scans `{field}:*`. It tests the literal text before
resolving ownership of matching keys. The reader still checks shadowed keys
and tombstones. Generic `.begin`/`.bg` uses the escaped literal prefix as a
seek range and verifies it before the ownership check. For scoped reads the
planner groups up to 16 visible keys and probes small intersections directly.
Larger groups use cardinality hints to choose membership probes or set reads.
Batched searches can reuse up to 128 matching keys per predicate within the
same planner. Filtered scan preparation continues to test values per UID.

HTTP values use `_parse_http_headval_term` and `_get_uids_for_http_headval`.
The header name is exact; a modifier applies only to its value. A prefix scan
includes the name and value prefix. Glob metacharacters are escaped for SCAN.
Values may contain additional colons.
Header collection and its automatic additions from active YAML rules control what
is available in the index; batching cannot recover uncollected values.

### Standalone NOT

`NOT` binds to the next field term only, case-insensitively. Every OR path requires
a positive bound, which may be outside a parenthesized group, avoiding an implicit
all-document universe. Missing
operands, repeated NOT, NOT before AND/OR, and negated debug/since directives are
rejected. Validate before directive/AND removal so the operand cannot silently
shift. Legacy `.not`/`.nt` behavior
is preserved; those suffixes cannot be combined with standalone NOT.

Criteria leaves keep their flat field-to-list structure. A leading `!` is an
internal marker on a negated field, never a user-facing field or index key:

```text
tag:type:router and not tag:vendor:mikrotik
=> [{"tag": ["type:router"], "!tag": ["vendor:mikrotik"]}]
```

`_get_matching_uids` delegates to `CandidatePlanner` (`utils/search_plan.py`).
Positive bounds run before exclusions. Negative terms subtract their individual
matching UID sets from remaining candidates; repeated negative values exclude
their union. Empty candidate results skip exclusion reads. `!` fields never reach
the indexer directly. OR branches are unioned only after their exclusions.

### Candidate planning (#254)

The read-only, request-local planner consumes both legacy groups and expression
trees. It flattens/deduplicates associative operations and factors common AND terms
out of OR branches; it never distributes groups into a Cartesian product. The
grouped example `(domain_requested:circl.lu OR net:185.194.93.0/24) tag:lang:php`
and its expanded form evaluate the shared PHP predicate once.

Planning reads existing `SCARD {field}:{value}` counts, once per distinct usable
key. Multiple counts use a nontransactional pipeline; no extra index, persistent
counter, write, migration or reindex is introduced. All costs, including this
pipeline, belong to the request and appear in `debug` command totals. Exact terms
have global count estimates; `/16`–`/24` CIDRs use their indexed scope, narrower
CIDRs use the `/24` parent count as an upper bound, broader networks and modifiers
have unknown estimates. AND estimates use the smallest known positive count;
OR sums estimates only when all are known (overlap can overestimate).
Counts guide evaluation order and the choice of read strategy. A zero estimate
still requires a lookup. Concurrent index changes retain existing non-snapshot
semantics. A backend failure propagates instead of producing partial results.

Conjunctions evaluate bounded positive operands first, known selective estimates
before unknown ones. For equal estimates the planner puts literal substring
terms after prefix terms. Exclusions operate only on the remaining candidates.
Repeated direct predicates cache UID sets within the original execution scope.
Current date windows, UID-level matching, result sorting,
pagination and export/history scopes are unchanged. No auth or route changes.

Compatibility exceptions are deliberate: IP/net terms within each legacy flat
criteria leaf form a union. Parenthesized operands intersect normally. Positive
criteria containing `http_headval` stay an opaque legacy leaf, evaluated against
the original request scope with their original field order. Legacy `.not`/`.nt`
terms keep their existing matching semantics.

`debug.planner` contains planning milliseconds (including counters), root and
predicate estimates, anonymous predicate IDs, field names, evaluation order,
scope sizes, result sizes and cache/legacy flags. Each step reports the chosen
`strategy`, `elapsed_ms`, physical command count and pipeline executions.
For capped searches, `steps` describes the most recent batch and `batch_totals`
summarizes all batches by predicate and strategy. Neither includes search
values or UIDs.
Debug on/off performs identical searches and backend commands. This planner is
experimental for performance: local comparisons do not substitute for the
representative deployment gate below, including concurrent page responsiveness.

#### Local read-only comparison, 2026-10-21

Development Kvrocks: 1,386,916 indexed UIDs; baseline matcher from
`06972ba8d462a537aaeb6b58815d1c6165d084df`. Three runs per variant in alternating
order, existing client diagnostics enabled for all variants. No index writes,
cache flush or application startup. Cache state was uncontrolled/warm, not a
cold-cache benchmark. Dates: 2026-06-16 14:43:07 through 2026-09-14 14:43:07 UTC.

| Workload | Baseline median | Planned median | Equivalent results |
| --- | --- | --- | --- |
| Issue #254 example, unscoped matcher | 0.687 s | 0.249 s | 544 UIDs |
| Same matcher within the 90-day last_seen scope | 1.136 s | 0.516 s | 384 UIDs |
| `http_server.lk:nginx tag:lang:php`, scoped matcher | 1.054 s | 1.000 s | 9,455 UIDs |
| `http_server:apache tag:product:plum254-nonexistent` | 0.306 s | 0.001 s | Empty |
| Issue example, page executor with a 90-day window | 3.274 s | 2.540 s | 19 IPs |
| Issue example, full-search/export query executor | 6.585 s | 6.151 s | 19 IPs |

For the issue example, the old expanded query read 259,331 SMEMBERS items in
six calls. Both planned expanded and parenthesized forms read 88,735 in four
calls plus four SCARD counts. Planning took approximately 1–2 ms in these local
matcher runs. The scoped nginx query still performed 78 SCAN and 151 SMEMBERS
calls: this planner does not remove modifier scans. The missing exact tag stopped
before downloading Apache's 119,355 UID members.

Page comparisons included matching UID sets, IP order, timestamps, requested
hostnames and pagination; nondeterministic UID order within a set was ignored.
Median Python CPU for the page was 2.494 s versus 1.924 s; full search was
4.933 s versus 4.564 s. The consumer benchmark process peaked at 425 MiB RSS
across all sequential variants; this is not a per-variant memory comparison.
Reply volume is measured in items, not wire bytes. These runs did not measure
browser first-paint/progress, PDF/file generation, cold caches, per-variant peak
memory, or concurrent requests. The example returns fewer than 100 IPs; larger
page continuations are covered functionally by tests, not this live timing sample.
Do not generalize these local timings into a production speedup guarantee.

This is UID-level exclusion. A non-excluded matching UID can retain an IP whose
other scans carry the excluded value. Missing excluded fields also pass. The
broader asynchronous tag aggregation remains unchanged and may display excluded
tags from other scans. Page/full searches and `expand_ips` share the evaluator,
so exports and matching history apply the same exclusions while retaining their
distinct date scopes and existing pagination/order rules.

The in-memory tag-rule evaluator strips `!` and inverts the existing document
field predicate for each value. Header dependency analysis also strips it so
headers needed for negative rules remain collected. No tag-rule chaining is
introduced: computed tags are not input fields of parsed documents. Existing
differences in positive field evaluation between index search and in-memory tag
rules are not changed by the negation wrapper.

Tests cover the router/MikroTik example, same-IP mixed history, missing excluded
values, repeated exclusions, OR isolation, scoped/full date differences, quoted
values, malformed operators/directives, header dependencies and pagination past
100 IPs. Negation adds the reads needed for its predicates, including global field
scans for substring/prefix terms; it is a feature, not a performance optimization.

`since:N` is a time directive, removed from search criteria when allowed. One
positive integer is accepted. In the backend, if either date bound is omitted,
the directive supplies both inclusive UTC day bounds. Two explicit bounds take
precedence. Preserve validation and precedence when changing date handling.

## UID evaluation

`_get_matching_uids` evaluates each OR group independently, subtracts its NOT
matches as described above, and unions the completed results.

`get_uids_by_criteria` currently:

1. Seeds from supplied IP and network criteria. Multiple IP/network alternatives
   are unioned, including IP plus network; they are not a generic AND intersection.
2. Otherwise seeks a usable exact criterion (or header-value lookup) as a seed.
3. If no seed is found, a prefix criterion can directly collect matching UIDs
   from its value range. The legacy fallback for other criteria collects all
   base-field UIDs and leaves that criterion for later evaluation.
4. Intersects the remaining criterion values with the current candidates.

`get_uids_by_criteria_scoped` starts from supplied UIDs, intersects any IP/network
seed with that scope, then evaluates remaining criteria within it. Empty scopes
must not fall back to unscoped search. Preserve current early returns and do not
mutate caller-owned criteria or scope containers.

Generic repeated values intersect. Existing fallback and special-field behavior
must be characterized before refactoring: in particular, the unscoped header-value
fallback unions values and removes that field. Do not assume every internal branch
implements an idealized Boolean algebra or reorder criteria casually.

## Full search versus paged search

Discovery `count` uses the same inclusive `last_seen` dates and structured
predicates as paged Search. `app/utils/discovery_count.py` walks the timestamp
index in batches of 2,048 UIDs. It uses `CandidatePlanner.execute_batch` to match
each batch, resolves matching UIDs to IPs, and keeps one set of distinct IPs
across the entire window. It returns scalar counts. Requested hostname enrichment,
per-IP history and Meilisearch document reads are outside this path. When an
explicit `limit:N` is reached, the worker stops and leaves
`matched_observations` null. [Count API and polling](../discovery.md)

`execute_search` obtains matching UIDs and intersects them with interval overlap:

```text
last_seen >= from_ts AND first_seen <= to_ts
```

The bounds are inclusive. Results group by IP and sort by descending maximum seen
timestamp, then IP string. Full export jobs use the complete filtered set, not the
currently rendered page. Full JSON exports fetch documents from Meilisearch.

Resolved CSV exports also call `execute_search` for the full overlap scope.
`_run_resolved_export_job` passes matching IPs and `timestamps[ip].max_seen` to
`utils/resolved_export.py`, with a loader for matching Meilisearch documents.
`collect_report_ptr_fqdns` reads only their `body.hostnames` PTR entries;
no reverse-DNS query, extra age cutoff, or index write occurs. Missing documents
produce warnings; other Meilisearch read errors stop the export.
The four CSV columns are `ip`, `last seen` (UTC), `ptr` (stored scan PTR names),
and `pdns` (deduplicated CIRCL A/AAAA names associated with the IP). PDNS records
must overlap the exact resolved search interval (`time_first <= to_ts` and
`time_last >= from_ts`, inclusive), using `results.time_range`, including `since`.
Missing/invalid/reversed PDNS dates are excluded. Filtering is local because
the CIRCL API does not document temporal request parameters. PDNS credentials, fixed
upstream URL, disabled active queries, redirect refusal, response-size/read-time
bounds and CSV injection protection live in this helper. Lookup failures retain
rows and use the existing bounded job warnings/progress UI.

The three `export_resolved_*` routes have separate FAB permissions; POST start
validates CSRF, syntax and dates before starting work. Jobs are owner-bound,
status/download reject wrong export types, and downloads expose only completed
atomic files. A per-process semaphore permits two workers; the job-state lock
also enforces one active resolved export per owner. Worker failures release slots
and remove incomplete files without returning exception details. The existing
export artifact retention task covers CSV files. Role seeds are updated in
`webapp/security_roles/read_only.yaml`; no database schema change.

`execute_search_page` uses a different selection:

1. Select an inclusive `last_seen` window ending at the current cursor.
2. Evaluate the query inside those window UIDs.
3. Group/sort IPs, exclude session `seen_ips`, and probe `limit + 1` IPs.
4. If more results remain in that window, keep its cursor. Otherwise move to
   `current_from - 1`. Return `has_more`, `next_cursor`, `stopped_in_window`, and
   the other pagination metadata used by the client.

The default page size is 100 IPs, not 100 UIDs. Sessions retain query, dates and
seen IPs and are bound to their creating user. The client doubles empty windows,
retains a partially consumed window, and returns to one-day windows after a
completed window with hits. An unchanged cursor can end the current client fetch
loop while leaving Load more available; do not equate it with exhaustion.

`expand_ips` fills displayed IPs with all matching UIDs whose intervals overlap
the requested range. The separate `tags` route aggregates tags from all eligible
UIDs for those IPs in the range, including UIDs that do not match the query.
These are different scopes. Expansion does not discover new IP rows.

`_build_timestamp_array`, shared by page and full search, calls
[`search_timestamps`](../../webapp/app/utils/search_timestamps.py) with already
matched IP/UID pairs. Batches of 250 pairs check `SISMEMBER ip:{ip} uid`, then read
only `first_seen` and `last_seen` using `HMGET doc:{uid}` for confirmed members.
Each reply has fixed field cardinality; no full IP membership set or document
hash is transferred. The helper uses the caller's generation client, preserving
inherited keys, copy-on-write ownership, tombstones and pinned old readers.

Keep membership checks: reading matching `doc:{uid}` keys directly changes
behavior when UID-to-IP and IP membership indexes disagree. Empty scopes return
empty metadata, and missing documents retain null timestamps. Partial, reversed,
ISO and millisecond timestamps use the existing normalization. Bounds still cover
only matching UIDs; IP ordering, dates and cursor rules remain unchanged. This does
not limit candidate UIDs to the visible page size. Other callers, including IP
detail, retain `get_timestamp_for_ip` and its optional full-history behavior.

The earlier scoped-read change retained one full IP-membership read and one
metadata pipeline per candidate IP. The scalar helper removes that repeated
transport while leaving criterion scans, criterion set replies, matching and
stored indexes unchanged. This differs from rejected #161, which batched large
set replies. No new index, migration or shared result cache is involved.

Maintainer debug reports motivating the earlier scoped change recorded 128,031 history document
reads for 5,077 matching UIDs, and 54,923 for 1,081. The latter took 210.56 s and
51.51 s in two runs despite identical document-read counts. These observations
identify excess reads and variable latency; they do not establish the speedup of
scoped reads. Compare `ip_history_timestamps`, first response and first-results
time on the same queries/dates. Older reports use HGETALL; scalar reads use
SISMEMBER/HMGET. The follow-ups below record observations for each implementation.

Unit tests compare full/page responses and explicit IP ordering with the previous
read-all-then-filter path, including more than 100 IPs, continuation and incomplete
indexes. Scalar batch-boundary tests preserve empty scopes, duplicate UIDs, missing
documents and normalization; disposable Redis integration verifies pinned parent
and child generations. These tests establish semantics, not production speed.

UI date inputs normalize days to start/end boundaries. Backend defaults without
explicit bounds use current UTC time minus three calendar months through now.
Avoid treating these defaults as identical to day-normalized UI dates.

## Search optimizations already implemented

The following mechanisms exist at the inspected baseline. Preserve their purpose
when modifying search; no quantitative speedup is claimed without measurements.

| Mechanism and code location | Why it helps | Limit / invariant |
| --- | --- | --- |
| Reverse sets, `KVrocksIndexer.add_documents_batch` and exact lookups | Resolve known values directly to UIDs without parsing full scan documents | Search `{field}:{value}`, not forward `{field}s:{uid}` sets |
| Cardinality planning, `CandidatePlanner`; legacy helpers in `get_uids_by_criteria` | Select positive seeds with existing SCARD counts; factor common predicates | Counts are hints, not results; preserve legacy IP/net union and opaque header groups |
| Indexed `/16`–`/24` networks, `_get_uids_for_net_value` | Reuse precomputed network scopes rather than inspect every document IP | Broad networks still require many indexed scopes; preserve final IP checks outside indexed masks |
| Sorted-set dates, `get_uids_by_time_range` / `get_uids_by_last_seen_range` | Select timestamp ranges through indexes instead of reading every `doc:{uid}` | Full search still evaluates unscoped criteria before intersecting dates; only page search applies a time UID scope up front |
| Adaptive windows, `execute_search_page` and `runSearchPage` | Start with recent data; skip sparse history in progressively larger windows | Windows grow 1, 2, 4, ... days up to 4096, retain partially consumed windows, and reset after a completed window with hits |
| First 100 IPs and `limit + 1` probe, `execute_search_page` | Reduce initial response/rendering and determine whether a window needs continuation | Query evaluation and grouping still materialize window results; the limit does not bound all backend work to 100 records |
| Scoped history metadata, `_build_timestamp_array` / `search_timestamps` | Read membership and two timestamp fields only for matching UIDs in bounded scalar batches | Criterion scans/set replies remain; IP detail retains the separate full-history helper |
| Session `seen_ips`, `query` | Avoid returning an already displayed IP when continuing within/across windows | Session stores continuation state, not cached complete query results; preserve ownership and expiry |
| Deferred history, `expand_ips` / `processIpExpansionQueue` | Render initial IP rows before retrieving all matching UID history | Client batches at most 200 IPs; server caps at 200. Histories of those IPs can still contain many UIDs |
| Deferred tags, `tags` / `processTagLookupQueue` | Load badges independently of document rendering, directly from Kvrocks | 200-IP batches, one request in flight per queue, deduplication and resolved-IP tracking. Keep full eligible per-IP tag history |
| Existing pipelines in metadata helpers and enrichment routes | Group UID-to-IP, requested-hostname, document metadata and tag reads to reduce sequential waits | Some helpers use default transactional pipelines; others explicitly use `transaction=False`. These are not uniformly bounded pipelines |
| Request cancellation and generation checks in the template | Stop obsolete browser requests and reject stale enrichment responses after navigation/new search | Browser abort does not guarantee that already-running backend work stops |

For example, `tags` pipelines `ip:{ip}` sets, then `doc:{uid}` metadata, then
eligible `tags:{uid}` sets. `expand_ips` also pipelines metadata and tag reads,
but its initial per-IP set reads remain individual. `_filter_uids_by_network`
already pipelines UID-to-IP reads. Do not describe all Kvrocks reads as serial or
all of them as batched.

The frontend yields between page requests so rendering can progress. Tag and
history queues have independent in-flight guards; they are not an unbounded
request per UID. Preserve those guards and stale-response checks when changing
asynchronous rendering.

### Remaining cost centers

The date window limits eligible results. Catalogue fallbacks can still scan
field keys outside that window. Unscoped exports read full matching postings
before the interval-overlap check. Very common substrings can match more keys
than the small catalogue cache holds and require repeated scans across batches.
Multiple OR groups or values can repeat work. Asynchronous enrichment improves
time to first display while adding later requests; it does not eliminate total
history/tag work.

Scoped engine filters check bounded batches of UID membership with
`SMISMEMBER` when the window is smaller than the Masscan index. Managed
generations use the same command for batches of logical-key ownership checks.
UID-to-IP lookups use `MGET` across those resolved keyspaces. Timestamp reads
group membership checks by IP in batches of up to 500 selected UIDs.
The date window, implicit Nmap complement, timestamp membership checks and
result order retain their existing semantics.

The rejected #161 optimization targeted sequential reads in four specific loops. It
does not implement a new index, a result cache, early server-side set intersection,
or a cardinality-based planner. Treat those as separate proposals with their own
behavior and resource checks.

## IP detail web links

`IPDetailView.detail` reads IP timestamp metadata and pipelined
`fqdn_requesteds:<uid>` values to discover every requested-hostname choice. It
selects the group's UIDs before loading full Meilisearch documents or tags.
No hostname means IP-only (empty requested-hostname set); unknown nonempty
hostnames return 404. The existing Kvrocks metadata contract is required: no
full-document fallback, index writes, or SQL migration are introduced.
Full IP metadata is still read, and all documents of the selected group are
loaded; this is not per-port pagination or a change to search matching.

`?fragment=1` on the same `@has_access`-protected route returns JSON containing
the selected hostname and the auto-escaped summary/scan blocks from the static
IP detail template, with `Cache-Control: no-store`. It introduces no new FAB
permission. Counts, tags and first/last seen are group-scoped; hostname choices
and virtual-host count remain IP-wide. Missing selected documents retain warnings.

`ip_hostname_groups.js` retains detached rendered groups in page memory and
shares in-flight requests per hostname. A generation check prevents stale
successes/errors from changing the selection, while successful late responses
remain reusable. Changes push the hostname into the URL; popstate reuses cached
groups. Failed loads are retryable, requests time out after 60 seconds, and a
reload refreshes the page-lifetime cache. Cached report selection is preserved.
Timeline observers are disconnected on swaps and recreated only for the mounted
group. WHOIS/PDNS state is not replaced. Tests measure selected-document reads
and race behavior, not representative live-backend performance.

IP detail web links use `utils/ip_links.py`, `port_web_scheme(port, tags)`, when
`IPDetailView.detail` builds each observation. Read `proto:http` from normalized
Kvrocks UID tags, never from raw Meilisearch document fields or a union of tags
across the IP's history. Tags remain UID-level: every port observation in a
multi-port document inherits that UID's tags; no per-port tag index is introduced.
TLS evidence is local to the observation's port (service name/tunnel or ssl-cert
script), not another port or a previous observation. Port number alone does not
establish TLS. No additional backend reads or reindexing are needed for link logic.

The template stores `web_scheme` on each observation pane and the scanned port
on the button as HTML data attributes. Refresh link visibility/label after a
Bootstrap tab change and hostname filtering, and read the active pane again on
click. URLs allow only HTTP/HTTPS and ports 1..65535, retain non-default ports,
use the selected requested hostname or IP, and bracket IPv6 literals. Do not
interpolate raw port values into inline JavaScript. Unit tests cover scheme
selection, the actual view with fake storage, and actual JS helpers with a DOM
stub; these do not replace an interactive browser check on deployed scan data.

## Opt-in performance diagnostics

Interactive queries accept standalone `debug`, case-insensitively. `parse_query`
removes it only with `allow_debug_directive=True`: page search, full search/export
and `expand_ips` opt in. Field values such as `http_title:debug` remain intact.
The default parser used for tag-rule validation still rejects the directive.
It does not create an index field or change the stored query/session/date rules.
Activation is documented here and in the user search guide, but is not advertised
beside the search input. The Performance panel and JSON download still appear
after a response to a query containing `debug`.

`profile_search_page` in `utils/search_debug.py` wraps `execute_search_page`.
Only an enabled request creates `SearchDiagnostics`. Its client instance's
`execute_command` and `pipeline` factory are temporarily wrapped and restored on
return or exception. Never attach these hooks to a class, shared connection pool,
or global indexer. No extra Kvrocks commands are issued, no commands reordered,
and no pipeline transaction settings, SCAN hints or matching algorithms changed.

The response gains a `debug` object with `schema_version: 1`:

| Field | Meaning |
| --- | --- |
| `total_ms` | Monotonic elapsed time inside the page executor wrapper, including instrumentation |
| `stages_ms` | Sequential elapsed stages: setup, object counts, parse/dates, time scope, criteria, UID-to-IP mapping, IP history timestamps, sort/selection, requested hostnames, response assembly |
| `window` | Actual inclusive `last_seen` bounds for this request; empty if no window evaluated |
| `counts` | Prior seen IPs, requested limit, window UIDs, matched UIDs, candidate IPs before limit/seen filtering, probe IPs including the extra result, returned IPs |
| `kvrocks.commands` | Per-command direct calls, pipelined commands, direct elapsed/max elapsed ms, total/max reply items |
| `kvrocks.direct_ms` / `pipeline_ms` | Time inside synchronous client calls / complete pipeline executes, including connection acquisition, backend wait, transfer, retries and decoding |
| `pipeline_executions` / `max_pipeline_commands` | Number of execute calls (including empty ones) / largest queued command count |

SCAN counts reflect actual client SCAN calls, not generator creation or yielded
keys; its reply items count keys. Set replies count members, range replies count
UIDs, hash replies count fields, scalar replies count one and missing replies zero.
Repeated reads count repeatedly. These are neither byte sizes nor unique result
counts. Counts describe successful client calls; retries and MULTI/EXEC are not
additional logical commands. Pipeline duration cannot be attributed to individual
commands, so their `direct_ms` remains zero unless also called directly.

Stage times include client durations; do not add both. `ip_history_timestamps`
includes membership checks and timestamp reads for matching UIDs. Before the
scalar helper, it read each candidate IP's full membership set; before the earlier
scoped-read change it also read all historical document hashes before filtering.
A large SMEMBERS maximum versus a small `window_uids` count exposes read
amplification, not proof that a different transport will be faster.

The browser records `request_ms` through JSON decoding and `render_ms` for
synchronous DOM insertion, then shows the report after every response. It tracks
`first_response_ms` and `first_results_dom_ms` from the start of a fresh search;
the latter is not a browser paint measurement. Reports span Load more requests
until reset. Keep only the latest 100 detailed responses and cumulative totals to
bound retention. Ignore stale responses for diagnostics using the active request
controller. Render report text with `textContent` and download aggregates as JSON.

Neither initial page loading, asynchronous tags/expansion, Meilisearch retrieval,
exports, Flask serialization/session work after the executor nor proxy/network
time is included in backend timings. Browser request time includes the latter
waiting/transfer costs. No live progress is returned while a request is pending.
Exceptions retain existing error behavior and restore hooks; they do not produce
a completed diagnostic report. Instrumentation stores no keys, arguments, query
text, IPs, UIDs or result bodies. Diagnostic overhead and concurrent enrichment
can affect observed durations: use repeated comparable runs, not a speedup claim.

Regression coverage includes debug-on/off response and transport equivalence,
parser scope, empty/invalid requests, cleanup after exceptions, and real redis-py
SCAN dispatch/pipeline queues with server I/O mocked. No live Kvrocks performance
claim follows from these tests. Follow the production-validation gate below.

### Production observations, 2026-09-12

Work stopped after scoped timestamp reads (`1b29d2a`). Diagnostics were introduced
in `88db83a`. The following measurements were supplied by the maintainer from the
deployed controller; they are not a controlled benchmark. All queries below used
`debug`. Response timestamps are UTC and identify the final response of each run.

| Query / implementation | Final response UTC | First response | First results inserted into DOM | Matching UID / candidate IP counts, second window | History HGETALL calls | Timestamp stage, second window |
| --- | --- | --- | --- | --- | --- | --- |
| `http_server.bg:nginx tag:lang:php`, before scoped reads | 14:20:41 | 20.153 s | 281.733 s | 1,081 / 670 | 54,923 | 210.557 s |
| `tag:lang:php http_server.bg:nginx`, before scoped reads | 14:25:21 | 4.520 s | 67.071 s | 1,081 / 670 | 54,923 | 51.510 s |
| `tag:lang:php http_server.bg:nginx`, after scoped reads | 14:35:40 | 0.572 s | 5.604 s | 1,081 / 670 | 1,081 | 2.252 s |
| `http_server.lk:apache`, after scoped reads | 14:38:52 | 3.548 s | 34.436 s | 6,539 / 2,344 | 6,539 | 9.305 s |

All runs returned zero IPs from the initial one-day window, then 100 from the
two-day window ending at cursor `1789163999`, with a 101-IP probe and continuation
inside that window. The nginx tag-first before/after pair selected the same number
of time-window UIDs (53,438), matching UIDs and candidate IPs, with the same
pagination values. These counts do not prove identity of the UID sets or IP order;
functional equivalence is tested separately. The earlier nginx-first run selected
52,728 window UIDs, so index contents also changed between some observations.

The scoped-read change directly accounts for the decrease from 54,923 to 1,081
HGETALL calls (about 98%). First-results time decreased about 12-fold between the
tag-first runs, but this whole speedup cannot be attributed to the code change:
the first window also became faster despite reading no history in either run.
Cache, concurrent work and client/backend latency were not isolated. Preserve
that distinction when quoting these results.

At the time of this scoped-timestamp benchmark, criterion ordering was still the
user's order on the scoped path, after IP/network
handling. Putting the exact PHP tag first avoided all 78 SCAN calls in the empty
initial window; with nginx first, those calls still occurred. The second window
retained 78 SCAN calls in either order. That fix implemented no automatic reordering;
the separate #254 candidate planner described above now introduces it.

The Apache report demonstrates remaining costs after the fix:

| Second-response stage | Time |
| --- | --- |
| Two object-count SCARD calls | 7.128 s |
| Time-window selection | 11.844 s |
| Apache criteria | 1.867 s |
| UID-to-IP mapping | 0.449 s |
| Scoped timestamp metadata | 9.305 s |
| Total executor | 30.634 s |

Counts and time selection account for about 62% of that response. The same
53,438-UID window took 0.453 s to select in the preceding nginx report, versus
11.844 s here, before Apache criteria were evaluated. This localizes variable
elapsed client-call time; it does not establish a Kvrocks CPU, disk, network or
Python scheduling root cause. Correlate future slow reports with controller and
Kvrocks CPU/I/O, indexing/reindexing activity and concurrent requests before
choosing another optimization.

The fix still reads full `ip:{ip}` membership sets and executes one metadata
pipeline per candidate IP. Apache therefore retained 2,750 direct SMEMBERS calls
(406 criterion reads plus 2,344 IP memberships) and 2,346 pipeline executes
(UID mapping, 2,344 timestamp pipelines, requested hostnames). The 100-IP response
limit does not cap candidate metadata work. Fewer HGETALL commands do not remove
these waits, global field scans or large set transfers.

Exact-filter ordering is now handled by #254. Choosing between reverse indexes
and per-UID field values, and resumable work inside a time window remain separate
work. None is part of the scoped-timestamp fix. Preserve the current date semantics,
matching, ordering and pagination until another change is explicitly designed
and validated against the regression and performance checks in this guide.

## Known differences: preserve or fix explicitly

These are existing observations, not new desired semantics.

| Topic | Current behavior / implication |
| --- | --- |
| `not` / `nt` | User docs warn that these are legacy suffixes and recommend standalone NOT. Generic Kvrocks modifier loops currently select no keys for these suffixes; in-memory tag matching implements exclusion. Example: nginx and apache UIDs, `http_server.not:nginx`, returns empty from the scoped indexer. A performance change must not silently introduce negation semantics. |
| Dates | Full search uses interval overlap; page discovery uses `last_seen` windows. A UID first seen before the range and last seen after it can match export but be absent from page discovery. Preserve both paths in an optimization; any unification needs an explicit behavior change. |
| Allowed modifiers | The user field table is narrower than generic parser acceptance; `tag` is explicitly exact-only in the current parser. Do not tighten validation incidentally. |
| IP/network and special fallbacks | Some branches differ from the general AND description above. Characterize them before changing seeds or evaluation order. |

When fixing one of these differences, state the before/after behavior, update
user docs and this guide, and test both index-backed search and tag evaluation
where applicable. Do not label that change as performance-only.

## Rejected optimization #161: performance regression

The bounded-read experiment for [#161](https://github.com/D4-project/Plum-Island/pull/161)
was introduced in commit `aeea750`, then rolled back. The four search loops use
the preceding serial implementation again: HTTP header-value matching, unscoped
candidate collection, unscoped modifier evaluation, and scoped modifier evaluation.
Existing pipelines elsewhere in the application are unaffected.

The experiment used a shared helper with at most 500 SMEMBERS commands per
non-transactional pipeline, and SCAN count hints of 1000. Key filtering and UID
intersections were preserved. Maintainer observations from the deployed controller:

| Observation | Bounded-read experiment | Previous implementation restored |
| --- | --- | --- |
| First 100 IPs, 3/93 days inspected | 348.930 s | 42.986 s |
| Indexed documents | 1,325,331 | 1,325,534 |
| Indexed IPs | 195,620 | 195,620 |
| Initial progress after rollback | Not measured separately | 0 results, 1/93 days, 3.539 s |

The reported totals indicate approximately **8.1 times slower** execution with
the experiment. These are maintainer-reported UI cumulative processing times,
not an independently controlled benchmark. The index changed between observations;
cache state, concurrent load and exact server-side bottleneck were not isolated.
This is sufficient operational evidence to reject deployment of the experiment,
not proof of a universal slowdown factor or one specific root cause.

### Why the tests did not protect performance

Before deployment, 149 tests passed, including 14 new tests. Another 4,000
before/after comparisons on a small stable in-memory fixture produced identical
UID sets. This established functional evidence and batching mechanics, not
performance at production scale.

The fake client did not model Kvrocks execution, storage I/O, socket transfer,
large response parsing, shared-process contention or representative set
cardinalities. Command-count assertions rewarded batching even when it could be
slower in practice. No live Kvrocks performance benchmark had been completed.

Limiting a pipeline to 500 commands does **not** bound response bytes: each set
can contain many UIDs. Time filtering still intersects after full matching sets
are read, so a narrow date window does not bound those reads. SCAN count changes
can also alter work per iteration. Large reply buffering/parsing and scheduling
are plausible factors, not confirmed causes. Fewer client waits alone cannot
establish an end-to-end improvement.

The rollback retains the independent matching, date and pagination tests in
[test_kvrocks_search.py](../../test/test_kvrocks_search.py). Assertions that required
the removed batching strategy were deleted. Do not weaken functional expectations
to accommodate another optimization.

### Gate for another performance proposal

Before deployment, compare baseline and candidate on representative Kvrocks data:
same query and dates, comparable index contents and load, repeated runs in alternating
order, and clearly identified cold/warm cache conditions. Measure first progress,
first 100 IPs, full-search/export time, response volume, peak memory, CPU and concurrent
page responsiveness. Include common high-cardinality values such as Apache/nginx,
scoped and unscoped searches, and multiple time windows.

Unit tests must still establish UID equivalence. If representative performance
validation is unavailable, report that limitation and keep the change experimental;
do not treat unit-test success or fewer pipeline executes as deployment approval.
Preserve the separate overlap and last_seen-window semantics and current not/nt
behavior during transport-only work.

### Scalar timestamp follow-up (#271, 2026-11-17)

A live profile of `port:22`, one historical day, found 1,559 matching UIDs across
1,558 candidate IPs. The earlier helper made 3,123 logical pipeline executions;
the scalar helper made 21, with the same results. Criterion matching still read
the full 84,693-member port set. This change addresses timestamp transport, not
that remaining criterion cost.

The following comparison used real Kvrocks, a copied SQLite database and actual
search view methods in Flask request contexts. The fixed range ended at
`2026-09-14T14:43:07Z`. Each scenario ran old/new, then new/old; a foreground lease
held reconciliation paused throughout. Existing caches were retained, so these
are mixed/warm observations, not controlled cold-cache results. The independent
Meilisearch CLI import continued concurrently. All result fields and visible IP
order matched exactly, excluding diagnostic timings. Medians of two runs:

| Query / range / path | Previous elapsed | Scalar elapsed | Previous / scalar CPU | Returned IPs |
| --- | ---: | ---: | ---: | ---: |
| `port:22`, 1 day, page | 0.510 s | 0.213 s | 0.336 / 0.152 s | 100 |
| `http_server.lk:nginx`, 7 days, page | 6.433 s | 3.056 s | 3.397 / 1.759 s | 100 |
| `http_server.lk:apache`, 7 days, page | 4.623 s | 3.096 s | 2.403 / 1.763 s | 100 |
| `port:22`, 1 day, full search | 2.524 s | 2.214 s | 1.792 / 1.639 s | 1,558 |
| `http_server.lk:nginx`, 7 days, full search | 9.729 s | 7.858 s | 5.755 / 4.910 s | 12,244 |

Serialized response sizes were unchanged: approximately 26 KB, 1.10 MB, 2.03 MB,
411 KB and 8.73 MB respectively, without diagnostic timings. Whole-process peak
RSS reached 435,740 KiB across both implementations and retained comparison
responses; this is not an isolated per-implementation memory comparison. Earlier
25-IP comparisons also covered `port:22 OR port:443` and a seven-day SSH window.

A separate eight-pair alternating comparison measured the scalar helper's first
25-IP SSH page after 20 seconds of reconciliation suspension versus after five
seconds of stable idle acceleration. Reconciliation was genuinely reparsing:
progress advanced from 54,850 to 60,150 captures. Median elapsed was 201 ms paused
and 226 ms after resumption (**+12.7%**); maxima were 305 and 297 ms. The **+10%
target was not met in this series**. Median timestamp time was 61.7 / 72.1 ms;
criterion time was 110.3 / 119.5 ms. Occasional compaction and concurrent Meilisearch
work prevent attributing the residual difference to one proven backend cause.

These measurements support deploying the narrower scalar read change; they do
not validate browser first-paint/progress, sustained concurrent users, completed
export files, ingestion lag, full-scale cutover or a universal latency bound.
Keep #271 open until those operational acceptance checks are complete.

## Reverse DNS filters

Capture ingestion records typed PTR names separately from the generic hostname
fields. Each UID retains its last observation time per name, including when a
later scan has a different name under the same UID. An IP-level sorted set
keeps that evidence tied to the UID so reconciliation and purge can preserve
or remove it with the original capture.

`ptr` matches historical UID membership. `lastptr` selects all names sharing
the newest PTR timestamp for an IP, then matches the candidate UIDs on that IP.
Small scopes read PTR evidence directly. Broad prefix queries seek a literal
prefix in the PTR reverse index. Broad substring queries scan PTR name keys.
The IP overview reads PTR history from the Kvrocks IP timeline. Search rows
use a batched lookup of the latest names on that same timeline. Both displays
pick the first name alphabetically when the latest timestamp is shared, and
depend on PTR coverage from ingestion or source reconciliation.

## Required change workflow and verification

[test_kvrocks_search.py](../../test/test_kvrocks_search.py) exercises matching and
actual search view methods against an instrumented in-memory store. It includes
header and generic matching, OR/AND, overlapping dates, and pagination beyond 100 IPs.
The view tests load selected methods with AST extraction to avoid application startup;
they do not exercise HTTP routes, browser rendering or live backend performance.

[Search route tests](../../test/test_search_routes.py) start with
[synthetic per-port reports](../../test/search_fixtures.py). They run the ingestion
parser, two detection rules and the managed generation writer. Flask's test client
then opens Search Scans, submits queries, follows cursors, loads tags and matching
ports, expands histories and downloads IP lists. The read-only permission list
comes from the installation role. The identity and access checks are simulated.
Outbound HTTP requests during these operations fail the test.

The query matrix checks explicit IP and UID expectations and requires a positive
example for every search field, including header values. It includes a three-way
substring search over HTTP titles, certificate subjects and issuers. Separate
cases cover invalid filters, UTC boundaries, overlapping intervals, shared UIDs,
IPv6 address matching, 137 IPs with tied timestamps, total versus page limits,
session ownership, expiry and switching the active generation between pages.

For three `.lk` terms joined by `AND`, the route suite checks explicit
`from_ts` and `to_ts` bounds and a frozen `since:1` search with `debug`.
All four boundary observations match the text. The two on the endpoints must
appear and those one second outside must be absent. The suite also checks
pagination across a change of UTC day, a total cap, an exact port filter and
an observation replayed after the window. The replay still qualifies for the
interval-overlap export.

Mixed queries exercise one through six terms in forward and reverse order,
combining exact matches, prefixes and substrings. Each term is also replaced
with a miss in turn. The six-term case runs with `since:1` and with and without
a total limit. An additional `OR` branch uses the legacy HTTP header matcher
with an optional `AND NOT` exclusion.

Check read volume separately from result correctness. Keep the window UIDs
fixed and add unrelated values outside it. Compare `debug.window`, the UID
counts in `debug.planner.steps`, `SCAN` reply items and pipeline executions.
A small result set alone does not establish that the engine avoided reading
keys outside the window.

Run the same route suite from the repository root with either command.

```bash
.venv/bin/python -m test.run_search
.venv/bin/python -m test.run_search --kvrocks /path/to/kvrocks
```

The first command uses the in-memory store included in normal test discovery.
The second starts a disposable Kvrocks process using a private Unix socket.
Pass the executable path. The runner creates temporary Flask settings, SQLite
and index state, disables scheduler startup and removes the temporary directory
on exit. Neither mode needs production data. These checks cover server-side
rendering and JSON responses. Browser interaction and production latency need
separate checks.

[Generation search tests](../../test/test_search_generations.py) run the production
generation reader against a synthetic store. They check expected UID sets under
inheritance, replacement and deletion, and cap commands, pipeline executions and
catalogue passes. The ceilings reflect current costs, including expensive
substring fallbacks. Tighten them when an optimization lowers these costs.

Run the [offline benchmark](../../test/benchmark_search.py) before and after a
change with the same number of unrelated keys.

```bash
.venv/bin/python -m unittest test.test_search_generations test.test_search_consumer
.venv/bin/python -m test.benchmark_search --keys 2000000 --max-pipelines 22
```

The benchmark streams synthetic keys through the three-field Trellix query
with 594 candidate UIDs. It checks four expected matches, including one UID
that matches two fields. On revision `4dc5552`, two million unrelated keys
produced 2,000,010 simulated pipeline executions. Filtering before ownership checks
reduces this to 22 while still streaming all two million keys. Elapsed time excludes
network and disk I/O, so check latency separately on a representative backend.

### Local comparison against `0fda244`

The HTTP test client queried a disposable Kvrocks server over a Unix socket.
The synthetic window held 12,189 UIDs. Each of the three value catalogues also
had 4,000 unrelated keys pointing outside the window. Measurements are median
server milliseconds from three `debug` requests per query, excluding browser
and network latency. They describe this fixture only.

| Query | Previous | Adaptive |
| --- | ---: | ---: |
| `http_title.lk:Trellix AND x509_subject.lk:v6.example AND x509_issuer.lk:Trellix` | 845.22 | 31.09 |
| `http_title.lk:Trellix OR x509_subject.lk:Trellix OR x509_issuer.lk:Trellix` | 811.41 | 35.76 |
| `http_title.bg:trell AND x509_subject.lk:v6.example AND port:443 AND x509_issuer.lk:trellix` | 557.32 | 16.20 |
| `port:443` | 14.65 | 14.78 |

The OR query still returned 12,187 keys from SCAN. Filtering those keys before
ownership resolution reduced pipeline executions from 12,211 to 31. A separate
comparison of 182 synthetic queries found identical page results, timestamps,
requested names, date bounds, pagination and exported IP lists.

Before editing, identify affected producers, index keys, query consumers and date
paths from the tables above. Record existing behavior with explicit expected UID
sets; a test that only checks the new helper is insufficient.

| Change area | Regression evidence required |
| --- | --- |
| Matching/transport | Exact, prefix and substring aliases; positive/negative cases; repeated values; colons; lowercase normalization; stable fixture equivalence |
| Scope/Boolean | Scoped and unscoped entry points; empty/disjoint scopes; AND across different UIDs on one IP; OR deduplication; IP/network combinations; input immutability |
| Headers | Exact header name; value-only matching; colons and literal glob characters; invalid inputs; scope exclusion |
| Time/UI/export | Inclusive bounds; intervals spanning the range; last_seen window boundaries; more than 100 IPs; repeated IPs across windows; cursor continuation; full exports beyond visible rows |
| Enrichment | Expanded history matches query; tag aggregation retains its broader per-IP scope; metadata stays associated with correct UIDs |
| Pipeline batching | 0/1/499/500/501/1001 keys; incremental consumption; all four callers across multiple batches; duplicate keys/UIDs; missing keys; no direct per-key reads in converted loops; propagated errors and resource cleanup |

Use instrumented in-memory clients for deterministic query/transport tests without
starting Flask or a scheduler. For consumer tests, isolate external services and
session state. Keep expected values independent of production matching helpers;
otherwise argument-order regressions can pass both implementation and test.
Characterization of a known defect is not endorsement of its semantics.

Run repository checks from the root:

```bash
.venv/bin/python test/run_all.py
.venv/bin/black <changed-python-files>
.venv/bin/python -m py_compile <changed-python-files>
PYLINTHOME=/tmp/pylint .venv/bin/pylint <changed-python-files>
```

For transport changes, compare UID sets, execute counts, latency and peak memory
on a stable representative Kvrocks fixture when available. Report unavailable
integration checks explicitly; do not substitute fragile timing thresholds in
unit tests. Documentation-only changes need link/content validation, not new
Python tests.

Before handoff, update this guide and affected user docs for contract changes.
Keep route authentication and session/export ownership intact. State remaining
limitations and baseline failures; never report equivalence from lint alone.
