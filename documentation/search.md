# Search

Contributor reference: [search engine internals and change contract](sysinternal/search_engine.md).

Plum Island stores parsed scan results in Kvrocks indexes. The main search UI uses these indexes to find matching scan documents and then loads full result details from Meilisearch when needed.

The optional Plum UI (`APP_THEME = "plum.css"`) provides the visual changes
described below; bundled themes retain the original templates.

The Plum search form labels its date range in UTC. The question-mark button next
to the keyword/tag switch replaces the table with query examples in the same
panel; examples are hidden initially. Press it again to return to the previous
keyword or tag table. The same controls remain available in the example view.
Both search themes display seven equally sized example cards, following the
Plum light/dark palette. Each explains its behavior before its clickable query:
`AND`, `OR`, parentheses, `AND NOT`, `.bg`, `.lk` and HTTP header values.
Click a query to fill and focus the input without submitting, then edit it or
press Search to run it. Cards adapt to narrow screens without overflowing.
The modifier examples compare
`http_server.bg:nginx` (`.begin`: starts with `nginx`) with
`http_server.lk:nginx` (`.like`: contains `nginx` anywhere).
Both match `nginx/1.26`; only `.lk`/`.like` matches `custom-nginx`.
The header-value example, `http_headval:x-powered-by.lk:php`, matches collected
`x-powered-by` values containing `php`; `.lk` applies to the value.
Token Search accepts plain text and can also be submitted with Enter.
Expanded raw scan reports use a locally bundled [Vitrine JSON viewer](https://ecrou-exact.github.io/vitrine/docs.html?page=components/json)
with Tree/Raw views, search, copy and download controls. Table sorting,
pagination, filters and bulk actions continue to use Flask-AppBuilder.

List pages have a collapsible Search & filter panel above the table. No field
is selected automatically: open the panel and choose Add filter to start.
Search (or Enter) applies the selected criteria across all pages, and Reset
returns to the unfiltered list. Saved filtered URLs reopen the panel with
their existing criteria and an applied-filter count.

Tags use compact, softly colored badges with the category separated visually
from its value. This styling is shared by IP details, scan-search results and
target results. Full values remain visible and wrap when needed; vendor links
on IP details keep their existing destination.

IP details show a separate overview card and one card per port, with a service
header, observation timeline and labeled report sections. Timeline selection
and the requested-hostname filter continue to update the selected observation
and group; the layout wraps for smaller screens.

## InfoIP API

For both search modes, IP evidence and tag/header discovery through an
authenticated client, see [Discovery API v1 and Plum-Virion](discovery.md).

`GET /api/v1/infoip/<ip>` is a protected, Swagger-documented endpoint
that returns distinct open ports and their co-observed tags for indexed scan
reports of one public IPv4 or IPv6 address. CIDR ranges are rejected with `400`.
It reads the compact Kvrocks indexes.
Each port entry has `port`, `protocol` (`tcp` or `udp`), `tags`, `first_seen`, and `last_seen` fields. TCP and UDP on the same numbered port have separate entries. A tag is associated
with a port when both occurred in the same scan report; tags are computed for the whole report,
so they do not necessarily describe that port's service. Results are historical
observations within the selected window, not a claim that each port is open now.
`last_seen` is the latest UTC open-port observation in the selected window.
`first_seen` is the earliest UTC `first_seen` stored in Kvrocks among selected HSH
report IDs containing that port. It can be earlier than the requested window;
it does not imply the port stayed open continuously.
Only reports whose `last_seen` falls within that window are selected. A gap
between scans does not imply continuous openness; older observations of the same
report ID are not individually dated by this index.

The default window is the rolling last 30 days. Use `?days=90` or pass both
`?start=2026-09-01&stop=2026-09-30`. Dates use UTC; timezone-aware ISO datetimes
also work. `days` cannot be combined with `start`/`stop`. The earliest permitted
start is two calendar years before the request, and future stop times are rejected.
The API returns `404` when the IP has never been indexed and an empty `ports` list
when indexed reports exist but none have `last_seen` in the selected window.
Access uses the `can_get` permission on `InfoIpApi`; the default Read Only
role includes it after `tools/initial_setup.py --roles-only` synchronizes roles.

New reports index the protocol automatically. For older reports, InfoIP fetches
only missing protocols for the requested IP from Meilisearch and caches them in
Kvrocks. If Meilisearch is unavailable, `protocol` is `null`. To populate the
entire existing index in advance, run
`.venv/bin/python tools/backfill_port_protocol.py --dry-run`, then
`.venv/bin/python tools/backfill_port_protocol.py`. The command reads
Meilisearch via `IN_MEILI_*` and updates only the `port_protocol` index in
`OUT_KVROCKS_*` from `tools/config.yaml`.

## Query syntax

The small swap icon at the right of the keyword table header switches between
keyword help (the default) and a catalogue of tags present in indexed scans.
Its five columns are Proto, Type, Products, Vendors and Vulns. Tags are
deduplicated and sorted; a tag must have at least one indexed document to appear.
This list is global, independent of the query and date range. It is cached for
60 seconds per web worker; reload after that interval to see recent changes.
For an existing index, initialize it once with
`.venv/bin/python tools/backfill_tag_catalogue.py` (see [tools](tools.md#backfill_tag_cataloguepy)).

Every tag is clickable (also Enter/Space): for example `vendor:ovh` appends
`tag:vendor:ovh` to the current query. Keyword controls still append `keyword:`.
Neither action submits a search; the swap preserves the query, dates and results.
The return icon occupies the right side of the tags header. Other tag namespaces
remain searchable through the normal input/autocomplete. Empty columns display
`No tags`; a catalogue loading error leaves keyword help available.

Search terms use the form:

```text
field:value
field.modifier:value
```

Terms inside one group are combined with `AND` by default. Explicit `OR` can be used between groups.

Operators are case-insensitive. Use a single operator between predicates:
`tag:proto:tls AND and since:30` is invalid because it contains two consecutive
AND operators. Write `tag:proto:tls since:30` instead. Prefix and substring
matching use `.bg` and `.lk`; Plum has no wildcard query syntax.

The query input suggests supported field names while typing: `po` offers
`port:`, `http_` offers HTTP fields and `x509_` offers certificate fields.
For a complete field such as `http_server`, the menu also offers
`http_server.bg:` (starts with) and `http_server.lk:` (contains). After a dot,
type `b` or `l` to narrow the modifier choices; `.begin` and `.like` aliases are
also suggested. Exact-only tags/tools and the separate `since`/`http_headval` forms
do not receive field-modifier suggestions.
Suggestions use the parser's field catalogue, loaded with the page; no index
lookup is needed for field names. Click a suggestion or use Up/Down followed by
Enter/Tab to insert it at the cursor. Escape dismisses the menu. Completion
preserves surrounding clauses and parentheses, skips quoted values and does not
submit the search. The original and Plum themes both support this behavior.
After `tag:` or `http_headval:`, the existing tag or header-name suggestions
continue to apply. Other field values are entered manually.

All themes share `static/js/search_autocomplete.js`, including keyword controls,
tag/header completion and example buttons. Search templates include
`search_query_helpers.html` to load the parser-derived catalogue and common JS,
and `search_query_examples.html` to display the examples; no theme-specific JS
copy is needed for these controls.

### Parenthesized alternatives

Use one level of parentheses to apply a shared filter to several alternatives:

```text
(domain_requested:circl.lu OR net:185.194.93.0/24 OR net:185.194.94.0/24) AND tag:lang:php
```

This is equivalent to repeating `tag:lang:php` in each OR branch. AND binds more
tightly than OR. Multiple sibling groups work, for example
`(port:80 OR port:443) (http_server:nginx OR http_server:apache)`.
Nested groups, empty groups, unmatched parentheses and `NOT (group)` are rejected.
Quote literal parentheses in values: `http_title:"Welcome (portal)"`.
The same grammar applies to report validation and tag-rule queries.

Legacy flat queries retain their special IP/network behavior: `ip:A net:B`
unions those address scopes before applying other filters. Explicit groups are
Boolean operands: `(ip:A) (net:B)` intersects them. Use explicit OR for new
alternative address queries to make intent clear.

Search uses existing per-value Kvrocks set counts to choose selective positive
filters first and factors shared filters without expanding every combination.
Counters are ordering hints, not cached results: a zero count still requires
evaluating the predicate. No migration or index rebuild is required.
Substring and prefix estimates remain unknown. Prefix lookups scan only the
matching range of field keys. Substring lookups can read values directly for
small candidate sets on `http_title`, `http_server` and `banner`.
The planner's performance remains experimental pending representative deployment
benchmarks; a smaller seed does not avoid all large set reads.

Examples:

```text
domain.begin:"circl.lu" port:443 http_server.lk:nginx
```

```text
http_server.lk:nginx OR http_server.lk:apache
```

```text
fqdn_requested.lk:ttrenov.lu port:443
```

```text
http_header:cache-control http_headval:x-powered-by.lk:php
```

## CPE identity tags

Store CPE identities as `cpe:/a:vendor:product` (application),
`cpe:/h:vendor:product` (hardware), or `cpe:/o:vendor:product` (operating system).
Search with `tag:cpe:/a:zabbix:zabbix`. The compact spelling
`tag:cpe:a:zabbix:zabbix` is accepted as an alias and normalized before lookup.
The same conversion applies to hardware and OS tags, quoted values, Boolean
expressions and NOT operands. Text inside other fields is not rewritten.

This is an exact tag lookup, not a prefix or wildcard search. Historical tags
stored without the slash require updated rule import followed by a full managed
index rebuild with retagging from observations. Query normalization alone does
not migrate stored memberships. Incremental rule comparison can normalize both
old and new tags to the same spelling and miss these historical memberships;
do not rely on an incremental retag for this migration.

## Saving report queries

Report creation and editing validate the Search query before saving, including
inactive reports. Validation uses the existing structured-query parser without
contacting Meilisearch or Kvrocks. A syntactically valid query need not currently
match any scans, and valid tags need not already exist in a rule or index.

Errors appear on the query field and retain the submitted text; failed edits do
not replace the saved query or schedule. Use `ip:2001:db8::1` for an address and
`net:2001:db8::/48` for a network, not a bare IPv6 term. Network prefixes are not
guessed or corrected. Explicit AND/OR/NOT and implicit AND retain their meaning.

Save-time checks additionally reject empty values, dangling AND operators,
invalid IP/CIDR values and ports outside 0..65535. IP, net and port modifiers are
not accepted in reports. Tag syntax and canonicalization come from
`plum_antibodies.validate_tag`; accepted case/legacy-prefix variants are saved in
canonical form, with quoted values preserved. Existing parser rules for other
fields/modifiers remain unchanged. `since:` and `debug` remain supported; report
date bounds still determine the reporting interval.

No database migration or automatic rewrite of existing reports is performed.
Execution-time query checks remain in place for preview, manual and scheduled
reports. Operators must correct previously stored invalid queries themselves.

## Excluding results with NOT

Use `NOT` before a field term to exclude matching scan documents:

```text
tag:type:router AND NOT tag:vendor:mikrotik
tag:type:router NOT tag:vendor:mikrotik NOT tag:vendor:cisco
port:443 AND NOT http_server.lk:apache
```

`AND`, `OR` and `NOT` are case-insensitive. `AND` remains optional. `NOT`
applies only to the next term, including its supported exact/prefix/substring
modifier. Every OR path must have a positive term, possibly supplied outside a
parenthesized group; `NOT tag:vendor:mikrotik` alone is rejected.
Repeated `NOT NOT` and negating an entire group are not supported.
`NOT` cannot target `since:` or `debug` directives or legacy `.not`/`.nt` terms.
Quoted field values such as `http_title:"NOT AND OR"` remain literal values.

Exclusions are evaluated per document UID, before grouping by IP. A document
without the excluded value is retained, including when that field is absent.
If one IP has both an excluded scan and another matching scan, that IP can still
appear. Its asynchronously loaded tags cover a broader history and can therefore
include a tag excluded from the matching scans. This is not a whole-IP blacklist.

For example, `tag:type:router NOT tag:vendor:mikrotik OR tag:type:switch`
excludes MikroTik router scans in the first group; the second group still accepts
all switch scans. Exclusions also apply to full exports and expanded matching IP
history, with the existing date semantics of each path. No reindex is required.

## Modifiers

Supported modifiers:

| Modifier | Alias | Meaning |
| -------- | ----- | ------- |
| `like` | `lk` | Substring match |
| `begin` | `bg` | Prefix match |
| `not` | `nt` | Legacy suffixes with differing index-search/tag-rule behavior; use standalone `NOT` for exclusions |

No modifier means exact match. `like` without any scope reducer may slow down the research. `http_headval` supports only header-scoped `like` and `begin` modifiers.

## Searchable fields

Scanner provenance is searchable with `engine:nmap` and `engine:masscan`, for
example `engine:masscan port:443`. The helper lists **engine — masscan or nmap**
directly below `tag` and `since` in both themes.

nmap2json 2611.4 adds `"engine": "masscan"` only to Masscan host reports. Nmap
reports stay unchanged. Kvrocks stores only Masscan memberships. `engine:nmap`
means all candidate UIDs except those marked Masscan, including all existing
reports without metadata. No history migration, backfill or scan-content rehash
is required. Existing reports are not rewritten or inferred from their banners.
An old Masscan report with no engine marker is therefore considered Nmap.

### Why Nmap is not marked

Nmap is the historical default. Marking it explicitly would add a redundant
Kvrocks membership for nearly every document and require backfilling installations
with two million existing reports. Instead, the existing candidate UID set already
defines the population: Nmap is that set minus the explicitly marked Masscan UIDs.
This avoids a bulk migration, extra Nmap index storage and Nmap-marker writes on
ingestion. Existing Nmap JSON and deduplication hashes remain unchanged.

`engine` is scanner metadata, not an Antibodies tag: use `engine:nmap`, not
`tag:engine:nmap`. Only nmap2json's explicit Masscan marker distinguishes new
Masscan reports; historical unmarked reports deliberately retain the Nmap default.

When another positive filter narrows the query, engine filtering stays inside
those candidates. A standalone `engine:nmap` is a broad search and can still
return most of a large index. Source metadata follows the retained observation
when deduplication replaces a document; it is excluded from content hashes.

### Open ports without application data

Use `nodata` to find open port observations with no scanner script result or
probed service. Observation dates, TTL and hostnames still appear in the port
history. A service name guessed from the port number still qualifies.

- `nodata:30` selects TCP or UDP port 30 without application data.
- `engine:masscan nodata` limits the search to Masscan observations.
- `port:30 nodata` applies both conditions to port 30 within an AND group.

Existing captures become searchable with this filter after source reconciliation.

In Scan Profiles, enter `nodata since:90` in **Search query (draft)** to use all
matching open TCP ports on configured targets. Use `nodata:30 since:90` to
select one port number.

To restrict a filtered scan to TCP port 443 on either of two configured names,
use `(fqdn_requested:a.example OR fqdn_requested:b.example) AND port:443`.
The profile editor and API also accept `port 443`. A target qualifies when a
matching observation records that TCP port as open inside the profile's time window.

### Target selection in filtered scan profiles

Filtered scan profiles accept a `target:` modifier for the configured targets
selected from matching observations:

- `target:fqdn` keeps originally requested hostnames, regardless of their DNS address family.
- `target:ip` keeps literal IPv4 and IPv6 addresses. Use `target:ipv4` or
  `target:ipv6` to keep one family.
- Omit `target:` to keep both configured hostnames and IP addresses.

For example, `nodata since:30 target:fqdn limit:100` selects up to 100 distinct
configured hostnames from the most recent matching observations. Each chosen
hostname keeps all matching ports in the time window. Two hostnames sharing an
IP count separately. A hostname assigned to both Masscan address families
counts once. Place each modifier once, at the top level of the query. In Search
Scans, `limit:N` counts distinct result IPs.

`target:` is exclusive to filtered scan profiles; Search Scans rejects it as
an unsupported keyword. It selects the output target identity, not a DNS
record or an observation field. `target:ipv6` therefore excludes FQDN targets,
even if they resolve to IPv6. PTR and certificate names do not become requested
FQDN targets. A search result must still match a configured target and an open
TCP port to become a scan candidate; a nonempty search can produce no candidates.

See [filtered scan profiles](scanning.md#filtered-scan-profiles) for execution
parameters and examples.

### Field reference

| Field | Modifiers | Description |
| ----- | --------- | ----------- |
| `ip` | | Host IP address |
| `net` | | CIDR network. Networks from `/16` to `/24` are indexed directly; other masks are resolved through the closest indexed scope and filtered |
| `fqdn` | `like`, `begin` | Fully qualified domain name found during enrichment, including TLS certificate DNS SAN and subject CN names |
| `fqdn_requested` | `like`, `begin` | FQDN originally submitted to the scanner |
| `ptr` | `like`, `begin` | Reverse DNS name recorded by a scanner in an observation |
| `lastptr` | `like`, `begin` | Most recently observed reverse DNS names for the IP |
| `domain_requested` | `like`, `begin` | Requested domain submitted to the scanner |
| `host` | `like`, `begin` | Hostname/subdomain part |
| `domain` | `like`, `begin` | DNS domain found during enrichment, including normalized TLS certificate DNS SAN and subject CN names |
| `tld` | `like`, `begin` | Top-level domain |
| `tag` | | Computed document tag |
| `engine` | exact only | `engine:masscan` selects marked Masscan reports; `engine:nmap` selects all others, including legacy reports. |
| `port` | | Open port |
| `nodata` | exact only | Open observation without scanner script results or a probed service. Optionally specify a port with `nodata:30`. |
| `http_title` | `like`, `begin` | HTML title |
| `http_cookiename` | `like`, `begin` | HTTP cookie name |
| `http_etag` | `like`, `begin` | HTTP ETag value |
| `http_header` | `like`, `begin` | Configured HTTP header name presence from `http-headers` NSE output |
| `http_headval` | header-scoped `like`, `begin` | Configured HTTP header value from `http-headers` NSE output |
| `http_server` | `like`, `begin` | HTTP Server header |
| `http_favicon_path` | `like`, `begin` | Favicon source path |
| `http_favicon_mmhash` | | Favicon MurmurHash value |
| `http_favicon_md5` | | Favicon MD5 hash |
| `http_favicon_sha256` | | Favicon SHA-256 hash |
| `banner` | `like`, `begin` | Service banner |
| `x509_issuer` | `like`, `begin` | Serialized TLS issuer DN when structured attributes are available |
| `x509_issuer_cn` | `like`, `begin` | TLS certificate issuer common name |
| `x509_md5` | | TLS certificate MD5 hash |
| `x509_sha1` | | TLS certificate SHA-1 hash |
| `x509_sha256` | | TLS certificate SHA-256 hash |
| `x509_subject` | `like`, `begin` | Serialized TLS subject DN when structured attributes are available |
| `x509_subject_cn` | `like`, `begin` | TLS certificate subject common name |
| `x509_san` | `like`, `begin` | TLS certificate subject alternative names |

Certificate-derived `fqdn`, `host`, and `domain` values require rebuilding/reimporting the Kvrocks index for scans collected before the parser change.

### Reverse DNS history

Use `ptr.lk:example.org` or `ptr.bg:mail` to match a historical scanner PTR.
Use `lastptr.lk:example.org` or `lastptr.bg:mail` for the latest names for each IP.
The date window selects candidate observations. The latest PTR is computed
across the IP's retained history, using the observation time. All names at the
latest time qualify. An observation without a PTR leaves this history intact.

Open the IP overview to see the latest PTR and expand its history with the
last observation date of each distinct name. Search rows show the same latest
PTR before the requested FQDNs, regardless of the search window. Both displays
pick the first name alphabetically when the newest observation time is shared.
Historical scans gain these filters through automatic source reconciliation
from retained Meili documents.
PTR values overwritten before this index existed can only be recovered from
older raw reports.

Certificate name compatibility: older indexes used `x509_issuer` and
`x509_subject` for commonName only. CN searches now use `x509_issuer_cn` and
`x509_subject_cn`; DN attribute searches can use, for example,
`x509_issuer.lk:"O=Example"`. Old SQL rules/report queries must be converted
before rebuilding fields. See the [certificate upgrade guide](../migration_full_cert.md).
DNs reflect available Nmap dictionaries, not canonical certificate identities;
where no DN can be constructed, preparation retains the parsed fallback value.

## HTTP header search

Only headers configured in `Config > Header Collection` are indexed. Active YAML
tag rules automatically add exact headers they reference to that collection;
manual entries remain supported. Header names and values are lowercased before
writing to Kvrocks. The `http_headval` autocomplete only suggests headers with
`Collect Value` enabled.

Header presence uses the normal field syntax:

```text
http_header:cache-control
http_header.lk:frame
http_header.bg:x-
```

Header values use a header-scoped syntax:

```text
http_headval:x-powered-by:php/8.2
http_headval:x-powered-by.lk:php
http_headval:x-powered-by.bg:php/8
http_headval:x-powered-by:"php 8.2"
```

The header name is exact in `http_headval` queries. `lk` and `bg` apply to the value part only.

## Date range

The structured search page applies a time range in addition to the query.

By default:

- start date is today minus 3 months
- start date is evaluated at `00:00:00`
- end date is evaluated at `23:59:59`

Initial IP discovery walks backward through windows of document `last_seen`.
Expanded IP history and full exports select documents whose seen interval overlaps
the selected range. These scopes differ for documents spanning the entire range.

## Result loading

Add `limit:N` to stop a structured search after N distinct IP rows across all
pages. For example, `banner.bg:"RFB 0" since:30 limit:25` returns up to 25
matching IPs in the usual newest-first order. With an explicit limit the UI
loads additional pages automatically until reaching the limit or the end of the
range. Several matching observations from one IP count once. The limit also
applies to exports, reports and the Discovery search API. An export uses its
usual interval-overlap date scope.
Without the keyword, paging can continue to the end of the selected dates.
Use one positive integer outside Boolean groups.

To get a full total, call the Discovery or Plum-Virion `count` operation with
`{"query":"port:443 AND tag:proto:tls"}`. Omit `limit:N` for this use. The
response counts each matching IP once and reports how many observations matched.
Large counts can be polled by ID. [Discovery API guide](discovery.md)

The UI starts with a one-day window and renders each response immediately, even
when fewer than 100 IPs match. It widens empty windows and continues until 100 IPs
are displayed or the range is exhausted. Each response waits for its window's
query evaluation and metadata reads to finish.
Timestamp metadata is read only for matching UIDs belonging to each candidate IP;
unrelated historical documents are excluded before those reads. IP detail pages
retain history within the selected requested-hostname group.
Exports apply the query to the full date range and respect any explicit `limit:N`.

### Resolved CSV export

The network icon beside **Download IP List** and **Download JSON** starts
**Download resolved (CSV)**. The existing progress modal tracks the asynchronous
export and downloads `resolved_ips.csv` when complete.

The UTF-8 CSV has five columns, one row per distinct matching IP:

```csv
IP,Port,last seen,ptr,FQDNS
192.0.2.10,"80, 443",2026-09-14 14:43:07,ptr.example.org,"one.example.org,two.example.org"
```

- `Port` contains the distinct matching open TCP ports, sorted numerically and
  separated by commas. IP-only searches include open TCP ports in the matching
  observations. A missing source can leave this field incomplete.
- `last seen` is the latest indexed scan observation among the query's matching
  documents, formatted as `YYYY-MM-DD HH:mm:ss` in UTC. Missing dates stay empty.
- `ptr` contains stored `body.hostnames` entries with `type: PTR` from the
  matching scan documents in Meilisearch. No reverse-DNS query is performed.
  Names are normalized, deduplicated and sorted in one comma-separated cell;
  requested/generic hostnames and scans outside the search are excluded.
  IPv4 and IPv6 are supported. No stored PTR means an empty cell.
- `FQDNS` combines deduplicated, sorted hostnames from
  CIRCL A/AAAA records and requested hostnames from matching observations.
  Plum filters the returned records using the same resolved search dates
  (including `since`): `time_first <= to_ts` and `time_last >= from_ts`, inclusive.
  Records with missing, invalid or reversed observation dates are excluded.
  The [CIRCL API](https://www.circl.lu/services/passive-dns/) documents no temporal
  request filter, so filtering happens locally, not through invented API parameters.
  An overlapping observation interval is not proof of continuous activity.
  These names are not actively resolved or proof of a current association.

The export covers the full search with its selected dates, using interval-overlap
semantics like other full exports; it is not limited to the visible page.
Rows sort numerically by IP (IPv4 first). Values are CSV-quoted as needed and
spreadsheet formula prefixes are neutralized.

Configure `PASSIVE_USER` and `PASSIVE_PWD` for CIRCL Passive DNS. If missing,
PTR/date export still works with empty PDNS cells and an explicit warning.
Missing scan documents produce a warning; available matching documents still
contribute their PTR names. Meilisearch read failures stop the export rather
than silently omitting stored data. PDNS timeouts, upstream errors,
invalid responses or oversized PDNS responses produce warnings and empty affected
cells, never a missing IP row. The modal stays open when warnings need review.

Workers read scans and enrich sequentially per export, with at most two resolved
exports per web process and one active export per account. PDNS uses connect/read
timeouts of 5/15 seconds and an 8 MiB response limit.
An oversized response is rejected, not silently truncated to a hostname limit.
Only stored Meilisearch documents and fixed CIRCL HTTPS requests are used;
no DNS PTR lookup or connection to a scanned service is made. Large exports can
take time.

Start/status/download routes require their own FAB permissions plus export
ownership; start also requires CSRF. Synchronize the bundled Read Only role using
`tools/initial_setup.py --roles-only` (also invoked by the update/deployment flow).
Custom roles need `can_export_resolved_start`, `can_export_resolved_status` and
`can_export_resolved_download` on `KVSearchView`. No schema migration or reindex
is needed. Files use the existing export folder and retention cleanup.

The **Results of last scans** panel on a target detail page uses the target's
oldest displayed scan timestamp through the current time. It renders IPs first,
then retrieves their tag badges asynchronously in the same 200-IP batches as
the structured search. Selecting an IP opens its IP detail page; its info icon
expands the matching scan results.

## IP detail web links

The Requested Hostname selector loads only that hostname's reports; opening a
`/ip/<ip>?hostname=example.org` link selects that group on the server before
fetching full documents. Without `hostname`, the page shows IP-only reports.
All hostname choices come from the compact Kvrocks index, not from loading all
Meilisearch documents. An unknown hostname returns 404 rather than displaying
unrelated reports. Incomplete hostname indexes need reindexing; the view does
not automatically rebuild them or fetch every full document as a fallback.

Switching groups updates the shareable URL without reloading the page. Already
loaded groups remain in page memory, including their selected observations;
Back/Forward and revisiting a hostname reuse them without another request.
Late replies can populate the cache but never overwrite a newer selection.
Loading failures offer Retry. Reload the page to refresh cached scan data.
Scan/port counts, tags and first/last-seen metadata follow the selected group;
the virtual-host count covers all hostname choices. WHOIS and Passive DNS remain
independent. No browser-persistent scan cache is created.

The Informations tab starts IP enrichment and Passive DNS only on its first
opening. Both requests run independently with centered loading spinners, so IP
information can appear while Passive DNS is still loading. Returning to the tab
reuses those results. IP and AS information appear side by side on wide screens,
stacking on small screens.

On `/ip/<ip>`, a port's open-web-service button appears when the active scan
observation has the indexed tag `proto:http`. Service names alone do not enable
the button. The link uses HTTPS when that port reports an SSL/TLS tunnel, a secure
service name (`https`, `https-alt`, `ssl`, `tls`, `ssl/...` or `tls/...`), or an
`ssl-cert` script; otherwise it uses HTTP.

The destination keeps the actual scanned port: HTTP on 8080 opens
`http://IP:8080`, HTTPS on 8443 opens `https://IP:8443`. Default HTTP/80 and
HTTPS/443 ports are omitted from the URL. The Requested Hostname selection is
used as the destination when selected, otherwise the IP is used. Switching a
timeline selection or hostname updates the button for the newly active observation.

Each port's grey header includes an interactive observation timeline. A point
marks a result's `last_seen`; a line extends from `first_seen` when the dates
differ. A vertical tick extending equally above and below the horizontal line
marks `first_seen` for a period with different start/end dates; hovering the tick
shows that start date. Equal dates produce only a point, without a tick.
Each port's observation count follows the selected hostname (or IP-only filter).
These periods do not prove continuous service availability. All ports
share the earliest/latest observation bounds for the selected requested hostname
(or IP-only results). Changing the filter recomputes these bounds; hidden
hostnames do not stretch the timeline. All points and periods stay on one line,
and a single distinct date gets a centered 150-day window (about five months).
The yellow band initially covers the 30 days ending at the latest observation
across the group's ports. It selects any report whose point or line touches the
band, including either edge. Drag either edge, or focus it and use the arrow
keys, to adjust the period for all ports. Each port shows the
latest Hostnames block and latest output of each script in the period, with their
source dates, all tags seen in the period, and the most recent TTL. Engine shows
`multiple` when both scanners contributed. Ports with no reports overlapping the selected period show
“No observations during this timeframe.” below their timelines.
Click a point, or focus it and press Enter/Space, to isolate its report. The band
turns grey. Click the grey band, or focus it and press Enter or Space, to restore
the previous window. The legend shows the line color of each scanner visible on
the timeline. Revisiting a cached hostname group restores its selection.
Points enlarge on hover/focus; the hover tooltip shows only the exact UTC
`last_seen` date. Timeline tooltips use `YYYY-MM-DD HH:mm:ss` in UTC, without
milliseconds. Results without usable
dates remain available through separate buttons. Observation details are loaded
on demand and reused when the selection changes.

## Passive DNS timeline

On the IP detail **Informations** tab, Passive DNS uses the same timeline
renderer in a single panel. Each record has a `Rdata (RRType)` label and a
`time_first` to `time_last` line, with a point at the end. All PDNS rows share
one date axis at the top and a continuous vertical grid. Their own time scale
is independent of scan ports and the requested-hostname
filter. Equal dates show only a point; a single distinct date uses the centered
150-day window. Hover dates use the same UTC format. RRName and count remain
available in the label tooltip. The most recently observed record is highlighted
initially; clicking a label or point highlights that row. Missing dates remain
explicit rather than being replaced by the current date.

### Active DNS verification

The heading keeps **Passive DNS** on the left and a refresh-icon **Active DNS**
button on the right (tooltip: **Resolve**). Click it to check whether the displayed
IPv4 still appears in the current A answers for each eligible PDNS hostname.
No active DNS requests run merely by opening the tab. Names are deduplicated;
non-A records and IPv6 views are not actively verified by this control.
The progress counter occupies the top-left cell of the grey timeline panel,
alongside the date axis. Its space stays reserved even before the first check.

Checks run asynchronously through the server's configured DNS resolver using
`dnspython`. Successful matches add a **red point at the verification time**, with a dashed connector
from the existing last-seen point, on the same row. The common PDNS scale expands
to include verification timestamps; port timelines are unaffected. Hover shows
the UTC verification time. The connector does **not** prove uninterrupted
resolution between the historical observation and the live check.

Historical points and stored `time_first`/`time_last` remain unchanged. Without a
known last-seen date, a matching result gets a point but no invented connector.
Results are kept only in page memory, not written to SQL, Kvrocks, Meilisearch or
CIRCL. Repeating a check replaces the previous live overlay.

Each row distinguishes a match, different address, NXDOMAIN/no A answer, timeout
and resolver failure. Resolver errors are not evidence that a name has stopped
resolving. Busy/error rows can be retried with the button. Empty or disabled PDNS
and records without a usable hostname/IP association leave the button disabled.

Operational defaults are four browser requests and four active DNS lookups per
web process, a five-second DNS lifetime, and a fifteen-second browser request
deadline. These are conservative bounds, not measured production throughput
targets. They are defined in `utils/pdns_resolve.py` and `static/js/ip_pdns_resolve.js`.
Resolution uses absolute hostnames without local search suffixes and does not
contact the returned IPs. Results reflect the backend resolver's view and cache,
not necessarily every public resolver or authoritative server.

The new route requires `can_resolve_passive_dns` on `IPDetailView`, plus CSRF
validation and a signed authorization for a hostname from the displayed PDNS.
Authorizations expire after one hour; reload the page if the row tooltip reports
an expired token. Install updated `requirements.txt` and synchronize roles with
`tools/initial_setup.py --roles-only` (also run by the update script and Docker
entrypoint). Custom roles need the new permission explicitly; no SQL schema
migration is required. Removing that permission disables access for that role
without touching stored history.

## Performance diagnostics

Add the standalone keyword `debug` to a structured search:

```text
http_server.lk:apache debug
http_server.lk:nginx since:3 debug
```

After each page response, including empty pages, open **Performance** below the
search controls. **Download JSON** saves a report for troubleshooting. The report
includes backend stage times, Kvrocks command counts and reply sizes in items,
window/matching/IP counts, browser request times and time to first results inserted
into the page. Keep the query and selected dates separately when comparing runs.

The `planner` object records planning time (including count reads), estimated
candidate counts, anonymous predicate IDs and evaluation order, scope/result
sizes, and reused predicates. For each step, `strategy` shows how Plum read the
index. `elapsed_ms`, `commands` and `pipelines` measure the work for that step.
A search with `limit:` also reports `batch_totals` across batches by predicate
and strategy. The step list shows the latest batch. `null` estimates mean unknown. Counter reads appear
under Kvrocks `SCARD` totals even when diagnostics are disabled; enabling `debug`
does not add search commands. Counts are global per indexed value, not per date
window. HTTP-header groups retain their legacy evaluation path and are marked
`legacy` in planner steps. Their internal seed is not reordered.

`debug` is case-insensitive and does not change filters, dates, ordering or
pagination. `http_title:debug` still searches for that value; `debug` alone is not a
valid search. Exports and IP history expansion ignore the directive while retaining
the same criteria. Tag-rule queries do not accept it.

This measures interactive search pages only. It does not measure initial page
loading, asynchronous tags/history, Meilisearch document loading or export jobs.
There is no live backend progress inside a pending page request. Client-call times
include waiting, transfer and decoding; they are not Kvrocks CPU time. Counts are
items, not bytes or distinct UIDs. Instrumentation adds overhead when enabled;
compare several runs rather than treating one report as a benchmark.

The browser retains the latest 100 detailed responses plus cumulative request/server
times and response count until a new search or reload. No query text, keys, IPs,
UIDs or document contents are included in diagnostics.
