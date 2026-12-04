# Getting Started

This guide walks you through your first scan end-to-end, from adding a target to reading results.

## General overview

Plum Island is not the scanner itself. Plum Island is the orchestrator and data analyzer.

Scans are executed by [Plum Pathogen Agent](https://github.com/D4-project/Plum-Agent). Agents request jobs from Plum Island, consume them, run the scans, and send the results back. Plum Island decides when jobs should be made available, keeps the queue under control, and analyzes the collected data.

Plum Island does not schedule scans at fixed times. It schedules the time between scans. This is part of its design philosophy.

The internal scheduler runs periodically and feeds the job queue for agents to consume. The default scheduler interval is 10 minutes. The scheduler does not fill the queue with all jobs at once; it keeps the queue sufficiently filled for agent consumption without overloading the system. After adding a target or scan profile, you may not see jobs immediately.

For a lab or demo, adjust `SCHEDULER_DELAY` through the
[Plum Settings](plum-settings.md) configuration workflow. Queue generation is
bounded per tick; lowering the interval does not remove backend bottlenecks.

## Prerequisites

- The Plum Island stack is running and reachable at `http://localhost:5000`. See the [installation documentation](installation.md) for install instructions.
- You have admin credentials. Docker deployments print generated credentials on first start:

```
[plum] =================================================
[plum]  Admin user    : admin
[plum]  Admin password: <generated>
[plum] =================================================
```

## Update an existing installation

The initial installation uses `setup.sh`. For an existing clone, stop the
controller and follow the [update procedure](installation.md#updating-an-existing-installation).
It installs current dependencies before invoking `./updisland.sh`;
the updater itself does not install Python packages.

This updates the application repository and fetches the latest Plum-Antibodies
YAML tag rules into `webapp/tags/`, even when they are newer than the submodule
commit pinned by Plum Island. Using the existing virtual environment, it applies
pending SQLite migrations, prints the current migration number, then synchronizes
security roles. A backup is saved beside the configured database before the first
tracked update and each later migration batch. For older releases and search-index
upgrades, follow the [versioned migration guide](migration.md).

## Step 1 — Add a target

1. Navigate to `Config > Targets`.
2. Click `+` to open the new target form.
3. Set `CIDR / Host` to your own authorized public IP/CIDR or a hostname resolving to your authorized public service. Replace this description with your actual target; do not scan a third party's example address.
4. Select a **Scan Profile**. The `Default banner scan` profile is available out of the box and scans TCP ports `22`, `80`, and `443` with the [default NSE scripts](tools.md#initial_setuppy).
5. Save the record.

Plum Island will make jobs available for active `Target x ScanProfile` combinations when the scheduler runs. You can watch queued and completed jobs under `Status > Job Status`.

Use a routed public target for this end-to-end example. Private/non-external scan
results are skipped by the result parser and will not demonstrate indexed search;
ASN-zero CIDRs are completed without scanning. A hostname with a private suffix
requires that suffix in `TLDADD` (for example `local`), but this only permits
hostname parsing: it does not make a private address eligible for indexing or
enable public-domain WHOIS for that suffix.

## Step 2 — Create an agent API key

Scans are executed by Plum Pathogen Agent, not by the web application itself. The agent authenticates with an API key.

1. Navigate to `Security > Agent Keys`.
2. Click `+` to generate a new key.
3. Add a short description (e.g. `lab agent`, `docker agent`) so you can identify the key later.
4. **Copy the key immediately.** It is only shown at creation time; Plum Island stores a hashed copy afterwards.
5. Save the record.

## Step 3 — Connect a Plum Pathogen Agent

Install and start a [Plum Pathogen Agent](https://github.com/D4-project/Plum-Agent) using the key from Step 2.

### Native (Python)

Follow the setup instructions in the Plum Agent repository, then run:

```bash
python src/agent.py
```

Set the Island URL and your key in the agent configuration as documented in its README.

### Docker

If you are running Plum Island with Docker Compose, start the Island stack first:

```bash
# Plum Island directory
docker compose up -d
```

Then start the Plum Agent container or compose stack and point it at an Island URL reachable from the agent:

```bash
PLUM_ISLAND=http://<island-host>:5000
AGENT_KEY=<key from Step 2>
```

If the agent runs in another Docker Compose stack, both stacks must share a network before the agent can use an internal service name. Otherwise, use the host or IP address that exposes Plum Island on port `5000`.

```bash
# Plum Agent directory, if using its compose stack
docker compose up -d
```

Once the agent is running it appears in `Status > Bot Status`.
Its detail page shows executable paths and versions reported by recent agents.
Older agents remain supported without this inventory. Restart an updated agent
after changing its tools to refresh the displayed information.

## Step 4 — View results

The agent polls for pending jobs, executes the scans, and submits results back to the Island.

1. Go to `Status > Job Status` to watch the job move from queued to finished.
2. When the job completes, click the **magnifying glass** icon on that row to open the job detail view.
3. The **Show Results** panel displays the full parsed scan output.

For richer search and filtering across all collected scan data, use `Analytics > Search Scans` or see the [search documentation](search.md).
