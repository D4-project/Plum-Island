# Administrative diagnostics API

`GET /api/v1/diagnostics/snapshot?task_uid=53410` provides a read-only
snapshot for investigating ingestion stalls after moving Meilisearch.
The optional `task_uid` selects one additional Meilisearch task.

Authenticate using the existing `POST /api/v1/security/login` endpoint
(JSON username, password and provider), then send its access token as
`Authorization: Bearer TOKEN`. An active member of the configured FAB
administrator role is required. Browser cookies and scanner credentials are
not accepted. An accidental method-permission grant does not bypass the
administrator check. Use HTTPS or the secured localhost SSH tunnel.

The response includes:

- Meilisearch host/port actually configured in the web process, health,
  version, document count, indexing state, ten recent `plum` tasks and the
  selected task's status, dates, duration, counters and error code/type.
- Latest persisted ingestion sample, its timestamp and unknown-count reports;
  at most ten pending job references and their Meilisearch task IDs.
- Reconciliation progress and pacing, including heartbeat and missing sources.
- `export_progress`: current export stage, job/task ID, elapsed stage age,
  completed job/document counts and cumulative timings for reading/parsing,
  Kvrocks ingestion (including rule evaluation and lock waits), SQL reads/writes,
  and Meilisearch submission/status checks. Counts describe work performed in
  this tick, not SQL commits. `sql_persist` includes the commit.
- On an empty export tick, `sql_queue_count` contains a single indexed lookup
  for an eligible job. The tick completes with zero counters and omits the
  `sql_load_rules` stage. A report committed after the check is eligible on
  the next tick.
- On submission, `read_parse` covers the archive read, port split, IP filter
  and structural validation. After Meilisearch confirms the job, `read_parse`
  covers the archive read, split and filter. The `kvrocks_ingest` timer then
  includes evaluation of the current detection rules and the index write.
- A tick can submit the next Meilisearch batch while finalizing the previous
  one in Kvrocks. In that tick, `meili_submitted_task_uid` identifies the new
  batch and `kvrocks_task_uid` identifies the confirmed batch being finalized.
  Compare the server timestamps with `kvrocks_ingest` to measure overlap.
  Their durations can cover the same wall time. Use completed documents
  between consecutive Meilisearch submission starts for end-to-end throughput.
- During managed Kvrocks ingestion, `kvrocks_write_mode` is `bulk` or
  `interactive`. `kvrocks_last_batch_size` is the number of documents in the
  last completed write. `kvrocks_bulk_documents` and
  `kvrocks_interactive_documents` count confirmed writes in the current export
  tick, including upserts. An absent counter means no writes in that mode.
  Bulk writes group up to 32 documents or 256 KiB of serialized input. A
  larger document is written individually. A search from the scan search GUI, including
  pagination, switches the next write to one document. Bulk writes resume
  60 seconds after the last GUI search completes. API, report and filtered-scan
  searches leave this timer alone.
- Scheduler start/finish events, overlap skips and misfires extracted from the
  latest log's last 256 KiB. SQLite lock mentions are counted in that excerpt;
  repeated traceback mentions are not distinct failures.

Each probe includes `ok` and `elapsed_ms`. Failed probes expose only the
exception class and, when available, a backend error code; other probes continue. HTTP 200 can therefore contain a
partially unavailable snapshot. Inspect every `ok` field.

No credentials, raw documents, raw log lines, backend error messages or
complete configuration are returned. Error codes can be correlated with the
admin-only Plum Logs page when more context is needed.

Collection is on demand, limited to one concurrent request per web process
(503 when busy), with 3-second Meili and 2-second Kvrocks socket timeouts.
These are per-operation timeouts, not a whole-request deadline. SQL uses the
application's database timeout. No inbox traversal, full document enumeration,
queue COUNT or index rebuild is performed. Queue samples may be stale; inspect
their timestamp. Log activity reflects only the configured local log directory,
not an authoritative live view of another scheduler process.

Poll sparingly (for example once per minute). Compare two snapshots to measure
progress; a single `processing` status or quiet CPU does not establish a stall.
If the selected task is `succeeded` but export is still pending, investigate
Plum/Kvrocks/SQL completion. `task_not_found` after a migration may mean task
history was not retained, rather than a lost document.

After deploying, restart Plum so FAB registers the API and its permission.
The pipelined exporter uses [SQL migration 38](migration-v0.2610.0-to-main.md#overlapping-report-exports).

Export timing is written atomically to `.export-progress.json` in `LOG_DIR`,
independently of SQL and Kvrocks. It changes at stage boundaries, when the
Kvrocks write mode changes and about every five seconds during continuous
Kvrocks writes. A long stage can have an old `updated_at`; `stage_age_seconds`
continues growing when read. A crashed worker may leave `active=true`: inspect
PID, timestamps and logs before concluding that it is still running. Multiple
hosts need a shared log directory to observe this local scheduler snapshot.
Telemetry write errors do not stop ingestion. Each completed/failed tick also
emits one INFO `Export timing` summary with document counts for both write modes.

With DEBUG logging enabled, `GUI search first page: response_ms=` records the
server time for each successful first-page request through the search GUI,
including response serialization. The log contains only the duration. Use these
entries in Plum Logs to measure the p95 for actual GUI traffic. HTTP transport,
browser rendering, pagination and Discovery API requests are outside its scope.
