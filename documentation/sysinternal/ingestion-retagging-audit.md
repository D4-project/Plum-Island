# Historical ingestion and retagging measurements

Production measurements from **2026-12-01 UTC**. Audited Island revision
`f2a0a8bd16afee634b2fc068127b57930b00199e`. Export timings cover completed
stages within the active tick. The diagnostic probes ran sequentially, so
values in one snapshot can represent slightly different times.
[Diagnostics API](../diagnostics-api.md)

## Agent report ingestion

| Observation | Evidence | Interpretation |
| --- | --- | --- |
| Queue at 15:45 | 1,015 reports and 63,971 port documents | Five-minute SQL backlog sample before export instrumentation. |
| Queue at 16:00 | 973 reports and 62,843 documents | Whole pending export queue, including jobs already submitted to Meilisearch. |
| Queue at 16:10 | 973 reports and 61,898 documents, zero reports with unknown counts | Sampled queue fell by 945 documents after 16:00. New arrivals and completions both affect the net change. |
| Meilisearch task `53410` | 2,500 received, 2,492 indexed in 223.283 s | About 11.2 indexed documents/s within the task. The difference between the counters does not establish a document loss. |
| Meilisearch task `53411` | 2,500 indexed in 217.651 s, finished at 15:52:53.648 | About 11.5 documents/s. At 16:01 the Island job rows still referenced this completed task and Meilisearch reported `isIndexing=false`. |
| Meilisearch task `53413` | 2,500 indexed in 154.233 s, finished at 16:06:44.251 | About 16.2 documents/s within the task. The observed finalization tick began at 16:09:36.686, 172.4 s after completion. This is the observed handoff interval, including any scheduler or restart delay. |
| Export finalization at 16:10:14.078 → 16:10:44.676 | Same tick and task `53413`, 227 → 460 documents and 1 → 2 jobs completed in memory. Twelve jobs in group. | 7.6 completed documents/s across the 30.6 s observation window. SQL persistence had yet to run for the group. |
| `kvrocks_ingest` span through the second observation | 36.982 s across two completed calls and 460 documents, third call in progress | 12.4 documents/s inside the completed spans, including parsing, tag evaluation, locks and backend calls. This is a pipeline stage measurement. |
| Other spans during the same tick | `read_parse` 14.503 s across three reports, `sql_load_rules` 2.336 s including context preparation, `sql_load_jobs` 0.023 s, `meili_task_check` 0.074 s | The read/parse span covers an additional report relative to the completed Kvrocks spans. The snapshot cannot time `sql_persist`, which comes at the end. |

At 16:10:44, Meilisearch reported 2,676,833 documents in `plum` and
`isIndexing=false`. The latest 256 KiB of logs contained zero SQLite lock
mentions at 16:10. Earlier logs showed SQLite contention on job claims and
report completion, plus late or skipped scheduler runs.

## Historical retagging

The samples cover revision `7e980cb98b5d` and 2,463,221 candidates. Checkpoints
reported `reparsing` and pacing reported `uses_meilisearch=true`. The full-mode
flag was unavailable in the snapshots. Progress counts include deferred
sources, exclusions and skipped concurrent deletions.

| Window (UTC) | Progress | Effective rate | Pacing observation |
| --- | --- | --- | --- |
| 16:00:32.088 → 16:10:14.078 | 1,008,928 → 1,010,912 | 3.41 docs/s across 582.0 s | `foreground` at both samples. |
| 16:10:44.676 → 16:17:42.054 | 1,010,912 → 1,012,160 | 2.99 docs/s across 417.4 s | `limited` at end. |
| 16:17:42.054 → 16:18:12.418 | 1,012,160 → 1,012,409 | 8.20 docs/s across 30.4 s | `limited` → `idle_boost`, with zero foreground operations at both samples. |
| 16:10:44.676 → 16:59:28.864 | 1,010,912 → 1,019,648 | 2.99 docs/s across 2,924.2 s | `foreground` at end, one active operation. |
| 16:59:28.864 → 16:59:59.824 | 1,019,648 → 1,019,648 | No checkpoint advance across 31.0 s | `foreground` at both samples, last job checkpoint 16:55:37. |
| 16:10:44.676 → 17:04:52.034 | 1,010,912 → 1,020,377 | 2.91 docs/s across 3,247.4 s | `limited` at end, zero foreground operations. |
| 17:04:52.034 → 17:05:22.641 | 1,020,377 → 1,020,608 | 7.55 docs/s across 30.6 s | `limited` → `idle_boost`, zero foreground operations at both samples. |

At 17:04:52, the job had recorded **41.4%** of candidates. The API projected
about **105 hours** remaining. Extrapolating the 2.91 docs/s window gave
**5.7 days** before catch-up and publication. At 16:10, the deferred-source
queue contained 1,869 entries and the exclusion counter was zero.

Direct snapshots recorded 1,010,912 → 1,030,304 candidates from 16:10:44 to
18:00:21, or **2.95 candidates/s**. From 17:59:21 to 18:00:21, the checkpoint
stayed at 1,030,304. Both snapshots showed foreground priority, one active
operation and a current pacing heartbeat. Ingestion advanced by 473 documents
in that minute. Across two cycles from 17:27:08 to 17:52:02, export steps took
957.08 of 1,494 seconds (64.1%) inside the ingestion-priority wrappers. This
figure measures export activity under those wrappers.

## Ingestion latency by stage

At 18:00, the backlog held **71,792 documents in 704 finished reports**, all
with known document counts. The ten job rows returned by the diagnostics probe
still referenced Meilisearch task `53423`. Their recorded end times were
**418–422 minutes** earlier. These ages describe a sample of ten unexported
rows selected without time ordering. Search visibility can precede the SQL
commit.

Three update intervals covered 2,220.48 seconds from the enqueue of task
`53420` at 17:16:47 to the enqueue of task `53423` at 17:53:48. The first three
tasks each received 2,500 documents. The logs recorded three finalizations
with 210 jobs and 7,392 documents.

| Stage | Seconds | Share of wall time | Mean per update interval |
| --- | ---: | ---: | ---: |
| Managed ingestion into active Kvrocks | 1,005.64 | 45.3% | 5 min 35 s |
| Meilisearch task processing, measured from server start to finish | 661.84 | 29.8% | 3 min 41 s |
| Report read and parse, across submission and finalization | 393.71 | 17.7% | 2 min 11 s |
| Remaining wall time, including scheduler gaps and other bookkeeping | 159.29 | 7.2% | 53 s |

Managed Kvrocks ingestion averaged 7.35 finalized documents/s within its
measured stage and accounted for 83.3% of the three finalization ticks. The
stage included controller processing and backend calls. SQL persistence in
those three ticks took 0.32 s combined. Across the three submission ticks,
report read and parse took 202.25 s out of 226.20 s. SQL persistence took
14.56 s, including one 12.20 s call.

Across the nine successful updates `53415`–`53423`, Meilisearch spent a combined
0.54 s between enqueue and start. About 68.7% of the interval from the first
enqueue to the last completion fell between updates, overlapping the Plum
stages in the table.

From 17:21:36 to 18:00:00, 352 completed report requests had matching lookup,
target synchronization, commit and total timers. Handler latency was 1.79 s at
the median and 16.83 s at p95. Target synchronization had p95 8.68 s and SQL
commit had p95 0.24 s. The slowest request spent 66.44 of 67.84 s synchronizing
targets. Across those requests, 68.9% of handler time fell outside the lookup,
target synchronization and commit spans.

The operator counted 52,593 entries in `webapp/app/jsons/0`, one
of 16 report buckets. File opening and reading shared the 17.7% report
read/parse stage with decoding, splitting, hashing and tag preparation.

The archived diagnostics support the 15:45 queue sample and the 16:10 task,
stage and checkpoint values. Other historical rate windows were recalculated
from previously reported counters and timestamps.
