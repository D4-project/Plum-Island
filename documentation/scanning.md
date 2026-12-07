# Scan Profiles, Scheduling, and Priority

Plum Island schedules scans per `Target x ScanProfile`.
This means one target can have multiple independent scan states at the same time, one for each effective profile.

## Agent requirement

Plum Island does not run scans directly from the web application.
Scans are executed by one or more Plum Agent instances.

The agent is available here:

- <https://github.com/D4-project/Plum-Agent>

Each agent connects back to Plum Island, asks for a job, downloads the required NSE scripts when needed, runs the scan, then sends the result back to the web application.
Agents visible to the server are listed in:

- `Status -> Bot Status`

Open a bot's detail page for **Tool versions**: the executable paths and version
strings for Nmap, Masscan and OpenSSL reported at startup. This inventory is
optional; older agents continue to work. Restart an updated agent after changing
its binaries to refresh the inventory. A reported version alone does not prove
that subprocesses are executable inside a confined scanner environment.

Existing SQLite installations need migration 40 before using this controller;
see [agent tool versions](migration-v0.2610.0-to-main.md#agent-tool-versions).

## Agent API keys

Before starting an agent, create an API key for it in the Plum Island web UI:

1. Open `Security -> Agent Keys`.
2. Click `+` / `Add`.
3. Save the generated key immediately.

The key is only shown at creation time.
After saving, Plum Island stores a hashed copy and only keeps the key identifier visible.

Use this generated key as the agent access key in the Plum Agent configuration.
The agent sends it as `AGENT_KEY` when calling the bot API endpoints.

## Per-profile scan stats

The authoritative runtime stats are stored in `target_scan_states` and visible in:

- `Status -> Profile Scans`
- the `Profile Scan Stats` table on `/targetsview/show/<id>`

For each `target/profile` pair, Plum tracks:

- `working`: at least one job for this target/profile is still running or pending
- `requeue_required`: the scheduler must regenerate this target after retiring old jobs
- `last_scan`: completion time of the latest finished scan cycle for this target/profile
- `last_previous_scan`: completion time of the previous finished scan cycle for this target/profile
- `cycle`: time delta between `last_scan` and `last_previous_scan`

## Target metadata and network information

Target details show insertion time (UTC), IPv4 CIDR / IPv6 CIDR / FQDN type,
and structured AS information separately from the editable description. Bare IPs
are host networks. AS records are shared by ASN; coordinates are **country
averages**, not host or AS geolocation. Legacy `as_bgp`, `as_description` and
`as_country` Python accessors read this shared record; old SQL columns are retained
only for rollback and are no longer authoritative.

`Targets.is_ip_cidr` is persisted for SQL filtering: `true` for IPv4/IPv6
addresses or CIDRs, `false` for FQDNs. It is derived from `value` on assignment
and ORM insert/update, never independently editable in forms or API payloads.
API read responses expose it. Existing databases require migration 24; fresh
databases create the non-null column directly. This classification does not
change normalization, public-IP validation, coverage checks or scan scheduling.

FQDN validation and registered-domain extraction use `pyfaup-rs` offline. This
handles public suffixes such as `co.uk`; optional `TLDADD` in `webapp/config.py`
and `tools/config.yaml` accepts private suffixes such as `local`. The old
`ONLINETLD`/`TLDS` settings are ignored. The target's WHOIS tab queries the
registered domain for FQDNs, or the network for IP/CIDR targets, only when opened.
Unknown/private suffixes have no public domain WHOIS lookup.

Network WHOIS uses the first IP to discover inter-registry transfers (including
APNIC transfer stubs), then queries the original CIDR at the destination registry.
ARIN retains its address-based `n` query to avoid ambiguous CIDR searches.
Only the five known RIR servers are allowed; referral loops are rejected.
This lookup does not modify CIRCL ASN information.

New CIDRs automatically queue enrichment. Every accepted scan receipt checks each
associated target and queues a lookup when its data is missing or its last
successful lookup is **older than 24 hours**. Exactly 24 hours is still fresh.
The dedicated `network_enrichment` scheduler job consumes this durable queue at
`SCHEDULER_DELAY`, independently of scan orchestration and export. FQDNs are never
resolved or enriched by this feature. Editing the target value clears old network
metadata and schedules a new lookup only if the new value is a CIDR/IP.

Opening `/targetsview/show/<id>` also checks missing/stale CIDR AS information
and calls the same refresh helper before rendering. Fresh information, including
ASN `0`, is reused. This automatic detail-view refresh is not a forced refresh:
leases/backoff still apply. A failed or busy refresh displays saved data and a
warning. WHOIS remains a separate, on-demand tab lookup.

Requests use `https://ip.circl.lu/geolookup/<network-address>`: only the first
address of the CIDR, including IPv6. The ASN-bearing response entry determines the
AS for the entire CIDR, even if other addresses belong to another AS.

Before scheduling a CIDR job, Plum checks that target's CIRCL information. A
successful lookup is reused for 24 hours, including ASN `0`; missing or older
data is refreshed before any job is queued. ASN `0` means `CIDR not announced`:
Plum creates finished, inactive jobs without assigning a scanner. These jobs are
excluded from result export because no scan JSON was produced. Routed targets
and FQDNs continue through normal scheduling. A failed, busy or time-budget-deferred
lookup with no fresh data postpones scheduling; it never counts as completion.

Skipped CIDRs advance target/profile completion timestamps (`last_scan` and
`last_previous_scan`) and cycle progress, so they are checked again when next
due. These timestamps therefore include routing-based completion without a scan.
Logs record `Scan skipped` with target/profile IDs and lookup timestamp; scheduler summaries
report `unannounced_jobs_completed`, `unannounced_states_completed` and
`routing_states_deferred`. A CIDR that becomes routed is scanned at its next due
programming after the cache expires. Existing queued jobs are not rewritten.
No additional database migration is required.

The detail button and list **Refresh Network informations** action force an
immediate lookup regardless of age/backoff. If a lookup is already running, the
action reports `busy` instead of duplicating it. Both actions require a form POST
with CSRF protection and their FAB permission: `can_refresh_network` and the
existing `mulresolvehwois`, respectively, on `TargetsView`. The configured role
seed grants the detail action alongside its existing list action; administrators
should grant the new permission to equivalent custom roles. Unauthorized controls
are hidden and direct requests are checked server-side.

The configurable HTTP timeout is `NETWORK_LOOKUP_TIMEOUT_SECONDS` (initially 10 s,
matching the existing geolookup proxy); `NETWORK_REFRESH_BATCH_SIZE` (initially 32)
limits each automatic pass. The worker also uses the existing queue-generation
time budget between lookups. These are initial operational settings, not throughput
guarantees; tune with production latency. No HTTP request holds a SQL write
transaction. A durable per-target lease lasts three timeout intervals and allows
recovery after a process restart. Failures keep previous data and successful-refresh
time and log a warning. Missing or stale data is retried no earlier than the next
scheduler interval; a failed forced refresh does not invalidate still-fresh data.
Insertion and scan receipt never depend on a successful CIRCL response.

For existing installations apply migration 23 before starting this code; see
[migration instructions](migration-v0.2604.0-to-v0.2610.0.md#target-network-metadata-migration-23).

## Scan-profile cycle boundaries

Each scan-profile cycle stores `max_target_id`, the highest `Targets.id`
visible when the scheduler starts that cycle. The current cycle schedules and
reconciles only active applicable targets whose ID is at or below this bound.

Targets created later have a higher ID and wait for the next cycle. Continuous
target imports therefore do not extend a running cycle indefinitely. An older
target associated with an explicit profile during a cycle may still join the
current cycle because target ID is the only membership boundary.

Within a running cycle, targets with `last_scan >= cycle.started_at` are not
scheduled again, even if their rescan delay has elapsed. Never-scanned targets
and targets last scanned before the cycle started remain eligible under the
normal rescan-delay rules. This boundary uses persisted timestamps and survives
restarts. Once the cycle finishes, the next cycle can schedule targets whose
rescan delay has elapsed.

This correction requires no database migration or manual state reset. Existing
queued and active jobs finish normally; the cycle closes when all applicable
targets are complete and no unfinished job remains. A running cycle at 100%
shows `finalizing` until those conditions are met.

The Scan Profiles list tooltip and profile detail page expose incomplete target,
queued job, and active job counts when a cycle remains running. A stalled active
job is requeued by the scheduler watchdog after two hours; orphaned working
states are released by the existing bounded repair sweep.

During migration, existing running cycles receive the current maximum target
ID. Their queued and active jobs, target state, and progress remain unchanged.

## Search export ordering

Finished scan results are always exported to Meilisearch before Kvrocks. The
scheduler reserves per-report ranges in SQLite before submitting a Meilisearch
batch of up to 2,500 documents, then records its task UID. It checks completion
on later ticks rather than waiting synchronously for indexing.

Scan orchestration and search-backend maintenance use independent scheduled
jobs. A slow export or report tick therefore cannot consume the
`scan_orchestration` job's single running-instance slot.

Archived job cleanup has its own ten-minute schedule. Each run processes up
to four batches of 128 expired jobs. It commits each batch before removing its
JSON files. If another SQLite writer is active, cleanup leaves that batch for
its next scheduled run.

If the task remains `enqueued` or `processing`, the scheduler does not write
Kvrocks and does not mark jobs exported. On later ticks it checks the same task
UID once without resubmitting the batch. Only `succeeded` permits the matching
Kvrocks documents to be written. A multi-batch job is written to Kvrocks only
after every Meilisearch batch for that job has succeeded.

Once a batch succeeds, the exporter can submit one successor before integrating
the confirmed reports into Kvrocks. Meilisearch indexing and Kvrocks integration
can therefore overlap. The successor's results remain unavailable in Kvrocks
until its own Meilisearch task succeeds.

A failed or canceled Meilisearch task leaves the job unexported. New-format
reservations retain their exact range for a later retry; older submissions
without a recorded start offset reset their export state. A lost acknowledgement
can replay identical document upserts. Migration 38 supplies the
`jobs.meili_submission_start` checkpoint column.
Individual Meilisearch HTTP requests are bounded by
`MEILI_HTTP_TIMEOUT_SECONDS`, and Kvrocks socket operations by
`KVROCKS_SOCKET_TIMEOUT_SECONDS`; both default to 10 seconds.

The `/bot_api/sndjob` log reports one accepted scanner JSON file and its number
of top-level scan results after the job commits. The scheduler's
`finished export_to_dbs` line reports `scanner_json_files_pending` (finished
jobs awaiting complete export at the start of the tick), `scanner_json_files_read` and
`scan_results_read` for this tick, `port_documents_split` (per-port documents
generated before parser filtering), `documents_submitted` (sent to Meilisearch),
and `documents_integrated` (confirmed in Meilisearch and written to Kvrocks).
Submission and integration normally happen on different ticks. Split/read counts
measure work performed in that tick, so retries or multi-batch jobs can repeat
them; they are not lifetime unique totals.

## Scan execution parameters

Ports and NSE scripts are resolved exclusively from the effective `ScanProfile`.
There is no global fallback list in `config.py`.

When an agent fetches a job:

- `nmap_ports` comes only from the job/profile
- `nmap_nse` comes only from the job/profile
- `nmap_additional_params` is an optional profile snapshot containing shell-free Nmap argv tokens
- profile parameters are empty by default; older agents ignore this additive payload field
- agents that support the field may use duplicate options to override their defaults
- NSE files are synchronized to the agent by filename and SHA-256 hash
- the file body is transferred only when the agent cache does not already have the expected hash

## Filtered scan profiles

Use **Search query (draft)** on a profile to derive targets and open TCP ports
from historical observations. The default window is 30 days; `since:N` supports
up to 90 days. Only observations associated with configured targets qualify.
PTR names and TLS certificate names are not substituted for requested hostnames.
Saving an enabled profile validates that at least one usable candidate exists;
disabled drafts still undergo syntax validation.

```text
tag:proto:tls port:443 since:30 target:fqdn limit:100
nodata since:30 target:ipv4 limit:100
```

`target:fqdn` keeps requested hostnames; `target:ip` keeps literal addresses;
`target:ipv4` and `target:ipv6` keep one literal address family. Omit it to keep
both kinds. `limit:N` applies after type filtering, choosing distinct identities
from newest matching observations first. Once selected, an identity keeps all
matching ports in the window. Two hostnames sharing one address count twice;
one Masscan hostname dispatched in both families counts once.

Place `target:` and `limit:` once each outside parentheses. They apply to the
whole query. In Search Scans, `limit:` counts IP rows and `target:` is unsupported.

Preparation stores durable work in Kvrocks and groups candidates by their exact
port set. NSE scripts and additional Nmap parameters still come from the profile
and are saved in the dispatched job. Masscan jobs are separated by address
family. Disabling the profile's `scan_enabled` setting (stored as
`filter_enabled` in SQL) suspends preparation and dispatch.

Current Island does not generate pinned `IP|FQDN` jobs. The paired-target work
in Plum-Agent and `cipher-audit.nse` requires a compatible Island job producer
and dispatch gating before it can be used through scan profiles. `target:fqdn`
continues to send normal hostname targets; it does not pin their historical IP.

## Cipher audit results

IP observation details recognize `cipher-audit`, plus legacy `cypher-audit` and
`cypher-list` script IDs. The summary uses the normal NSE output font and shows
`Post-Quantum Cryptography`, `tls_supported` and `sni_requested` when present.
Diagnostics appear under a collapsed **Details** control. Structured fields
take precedence; archived text-only results remain readable.

For post-quantum confirmation, the agent needs an OpenSSL CLI supporting the
selected group and permission to execute it and `timeout` from inside Nmap's
runtime environment. Check with the actual service account. Snap confinement
can deny execution even when the binary exists and runs from a normal shell.
`Unknown` is not a negative result: inspect diagnostics before concluding that
the service lacks support. See the
[Agent requirements](https://github.com/D4-project/Plum-Agent#post-quantum-tls-scans).

## NSE output in tag rules

The YAML-only `nse.body` criterion reads the raw `output` text of port NSE scripts.
Dedicated parsers still extract fields such as `http_header` and `x509_subject`.
Use `nse.body.lk:"text"` to match a fragment in any script output on the port,
or `nse.body:rdp.lk:"text"` to match only the `rdp` script. Omit the modifier
for an exact match. Use `.bg` for a prefix match.

The RDP script emits `tag: _plum_tag_:proto:rdp`. YAML matches it as text and
assigns the searchable tag.

```yaml
query: 'service:rdp OR nse.body:rdp.lk:"tag: _plum_tag_:proto:rdp"'
tags:
- proto:rdp
```

Plum evaluates `nse.body` in memory during ingestion. The raw NSE text stays in
the full report in Meilisearch. Kvrocks indexes only the resulting tags.
Changing a rule that uses `nse.body` can take time because the background worker
must reread each candidate's full report. An indexed criterion in the same
`AND` group can narrow the candidates. An `OR` branch that contains only
`nse.body` can require rereading the full corpus.

## Global target stats

The legacy fields on `targets` are kept as global aggregates:

- `Targets.working`: `True` if any profile for this target is currently working
- `Targets.last_scan`: completion time of the latest finished profile on this target
- `Targets.last_previous_scan`: previous value of the global `last_scan`
- `Targets.duration_html()`: delta between the two global timestamps above

These global values do not represent a full multi-profile scan cycle.
They only represent the last scan event observed on the target, regardless of which profile produced it.
For operational tracking, prefer the per-profile stats.

## Job priority

Scan profiles and jobs support five priority queues:

| Priority | Meaning |
| -------- | ------- |
| `0` | background |
| `1` | low |
| `2` | normal |
| `3` | high |
| `4` | urgent |

New jobs inherit the priority of their scan profile.
The `Priority Boost` action on an existing job raises it to priority `4`.

When a scan profile priority changes, already queued unfinished jobs are retagged gradually by the scheduler.

Relevant settings:

- `SCHEDULER_PRIORITY_RETAG_BATCH_SIZE`: queued jobs updated per profile and scheduler tick
- `SCHEDULER_ORPHAN_SWEEP_BATCH_SIZE`: stuck target/profile working states repaired per orphan sweep

When a Masscan profile has queued jobs without an address family, the scheduler
uses the same per-tick limit and commits up to eight jobs per transaction. Each
commit updates the affected targets and releases the database writer. After an
interruption, the next tick picks up the remaining queued jobs. A partial report
can release the target once all older jobs return. Its scan date advances only
after the regenerated work finishes. Regeneration covers the whole configured
target, including any slice that already returned.

For a running filtered cycle, surviving SQL work keeps its original ports,
target and address family. When a matching Kvrocks job exists, Plum attaches
the SQL row to it. Otherwise the scheduler queues the outstanding group when a
compatible agent is available. The cycle stays open while work is pending.

## Queue selection

When agents request work, Plum uses a dynamic weighted round-robin over the queues that currently have waiting jobs.

Base weights:

| Priority | Weight |
| -------- | ------ |
| `4` | 50 |
| `3` | 20 |
| `2` | 15 |
| `1` | 10 |
| `0` | 5 |

Only non-empty queues are considered.
If urgent and high queues are empty, remaining capacity is redistributed across the lower queues instead of being pinned to a fixed fallback order.
