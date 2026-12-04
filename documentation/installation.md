# Installation

## Requirements

- Python 3.10+
- Flask AppBuilder 4.8
- Meilisearch 1.22.2+
- Kvrocks unstable build 8f04af34+, with RocksDB 10.4.2+

Before starting the setup, make sure Meilisearch and Kvrocks are running and reachable from the web application.

See [Network requirements and data flows](network.md) for the ASCII topology,
incoming/outgoing connections, backend ports, scanner connectivity, CIRCL
enrichment, DNS, WHOIS, SMTP and installation-only dependencies.

## Setup

Clone the repository and run the setup script:

```bash
git clone --recurse-submodules https://github.com/D4-project/Plum-Island
cd Plum-Island
./setup.sh
```

The tag rules are provided by the `Plum-Antibodies` submodule. `setup.sh`
synchronizes and initializes it automatically.

### Updating an existing installation

Stop the controller and scheduler before applying schema changes. From the
Plum-Island root, fetch the code and install its dependencies before running
the updater:

```bash
git pull --ff-only origin main
git submodule sync --recursive
git submodule update --init --recursive
git submodule update --init --remote webapp/tags
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
./updisland.sh
```

This fast-forwards Plum-Island `main`, initializes submodules, then fetches the
remote tip of Plum-Antibodies. It applies pending numbered SQLite migrations to
the database configured in `webapp/config.py`, then synchronizes security roles.
The updater prints the path of its private SQLite backup before applying changes.
A repeat run reports the current migration number. If a migration fails, the
pending changes roll back and role synchronization stops.

`updisland.sh` does not run pip. Restart only after dependency installation,
migrations and role synchronization succeed. Current main includes migrations
through 40. Errors such as `no such column: jobs.meili_submission_start` mean
the running code expects a migration missing from the configured database;
check that the updater and application use the same configuration. MySQL
schema changes must be applied separately as described in the migration guide.

Preserve local changes and keep the existing virtualenv available. See the
[versioned upgrade guides](migration.md) for older releases, dependency changes
and search-index backfills. Reproducible deployments use the selected release
and its pinned submodules.

### Initial configuration

On a fresh install, `setup.sh` (not `updisland.sh`) asks for backend settings:

```
-------------------------
Basic Configuration:
KVROCKS Host Instance : 127.0.0.1
KVROCKS Port : 6666
Meili Database Host Instance : 127.0.0.1
Meili Database Port : 7700
Meili Database Password : YouNeedToChangeMeInProduction
Enable CIRCL Passive DNS enrichment ? (y/n) : y
CIRCL Passive DNS username : you@example.org
CIRCL Passive DNS API key/password : YouNeedToChangeItToo
-------------------------
Kvrocks Configuration : 127.0.0.1:6666
Meili Configuration : http://127.0.0.1:7700 using YouNeedToChangeMeInProduction
CIRCL Passive DNS : enabled for you@example.org
You may change all this configuration later in config.py
-------------------------
Are the parameters correct ? (y/n) :
```

If Passive DNS is selected and both credentials are supplied, the setup script
writes `PDNS_ENABLED = True`, `PASSIVE_USER` and `PASSIVE_PWD` in `webapp/config.py`.

Administrators can subsequently use **Security → Plum Settings** for Plum-specific
options. See [Plum Settings](plum-settings.md) for explicit defaults, required
restarts, configuration precedence and offline recovery. Framework settings remain
in `config.py`.
Leave it disabled if you do not have CIRCL Passive DNS credentials; the IP detail page and reports will skip this enrichment.

Review `webapp/config.py` and adapt it to your environment.

For upgrades to `v0.2610.0`, choose the [migration guide matching your installed version](migration.md): separate procedures cover `v0.2604.0` and `v0.2606.0`. Do not run a fresh setup against production data in place of a migration.

For a local demo run:

```bash
source .venv/bin/activate
cd webapp
python run.py
```

### Application logs

`LOG_LEVEL` in `webapp/config.py` sets the minimum severity for Plum-Island's
console output, including messages from its HTTP libraries. A saved override in
**Security → Plum Settings → Logging** takes precedence. Restart Plum-Island to
apply the effective setting. Standard levels are `DEBUG`, `INFO`,
`WARNING`, `ERROR` and `CRITICAL` (case-insensitive). Missing or invalid values
fall back to `WARNING`. Existing explicit `DEBUG` settings remain effective;
set `INFO` or `WARNING` to reduce production log volume, then restart the app.
`LOG_ENABLED` controls only the optional persistent file handler.

Enable persistent direct-run logs in `webapp/config.py`:

```python
LOG_ENABLED = True
LOG_LEVEL = "INFO"
LOG_DIR = "./log"
LOG_ROTATION_DAYS = 1
LOG_RETENTION_DAYS = 90
```

The application creates the directory and writes date-named files such as
`./log/agent-260722.log`. It switches files at local midnight even when the
application remains running. Generated logs are ignored by Git and removed
after the configured retention period.

## Docker

### Requirements

- Docker Engine 24+
- Docker Compose v2

Use a clean recursive checkout as the build context. The image installs the local
`webapp/tags` Python package from `requirements.txt`, so that submodule must be
initialized before building. Keep production configuration, credentials and scan
data outside the build context; do not build an image from a live data checkout.
The shipped launcher is a development/demo server; see the runtime limitations
below before treating this stack as a production deployment.

### Quick start

```bash
git clone --recurse-submodules https://github.com/D4-project/Plum-Island
cd Plum-Island
cp .env.example .env
```

Edit `.env` and set at minimum:

```
MEILI_KEY=<a strong random string>
```

Create the required external network once, before the first Compose start:

```bash
docker network inspect plum_net >/dev/null 2>&1 || docker network create plum_net
```

Then start the stack:

```bash
docker compose up --build
```

On first run the entrypoint will:

1. Generate `webapp/config.py` from the environment variables
2. Create the SQLite database and admin user
3. Load initial TCP ports, HTTP header tagging, tag rules, NSE scripts, and default scan profile via `tools/initial_setup.py`
4. Create the `Feeder` API role for automated target import tools
5. Print the admin credentials to stdout — save them before they scroll away

```
[plum] =================================================
[plum]  Admin user    : admin
[plum]  Admin password: <generated>
[plum] =================================================
```

The webapp is then reachable at `http://localhost:5000`.

### Configuration

The following settings are exposed by Compose through `.env` (see
`.env.example`). This is not an environment mapping for all Flask configuration:

| Variable | Required | Description |
|---|---|---|
| `MEILI_KEY` | Yes | Meilisearch master key |
| `SECRET_KEY` | No | Flask secret key (auto-generated if unset) |
| `ADMIN_USER` | No | Admin username (default: `admin`) |
| `ADMIN_EMAIL` | No | Admin email (default: `admin@plum.local`) |
| `ADMIN_PASSWORD` | No | Admin password (auto-generated if unset) |
| `PASSIVE_USER` | No | CIRCL Passive DNS username |
| `PASSIVE_PWD` | No | CIRCL Passive DNS API key |

The entrypoint enables Passive DNS in a newly generated config when both
credentials are supplied. Use **Enable Passive DNS** in Plum Settings to switch
it off or back on, then restart Plum-Agent to apply the saved value.

Compose also supplies `MEILI_DATABASE_URI`, `KVROCKS_HOST` and `KVROCKS_PORT`
using internal service names. The entrypoint generates `webapp/config.py` only
if that file is absent. Changing environment values does not rewrite an existing
config; a simple restart of the same container does not regenerate it. Config
is otherwise stored in the container layer, not a named volume. Set a stable
`SECRET_KEY` for deployments that recreate containers.

### UI theme

`APP_THEME` in `webapp/config.py` selects the CSS and template set. Restart the
web application after changing it:

```python
APP_THEME = "readable.css"  # Original templates and the bundled Readable theme.
# APP_THEME = "plum.css"   # Isolated Plum templates and styling.
```

The original application templates stay in `webapp/app/templates/`. Plum's
customizations live in `webapp/app/templates/themes/plum/`, using the same
relative filenames. Only `APP_THEME = "plum.css"` enables that override folder;
missing overrides fall back to the original templates and Flask-AppBuilder.
Views and URLs do not need to change. Other bundled themes use the originals.

For future Plum UI changes, edit the HTML files in `templates/themes/plum/` and
the stylesheets in `webapp/app/static/appbuilder/css/themes/`. `plum.css` imports
the local `static/vendor/bootswatch/readable.css` and `plum-components.css`, then applies its global
visual styles. Exact static asset routes serve the two project stylesheets at
AppBuilder's normal theme URLs. The original base template loads neither.
Plum's tag renderer is also isolated in `webapp/app/static/themes/plum/`.

Plum loads its CSS, JavaScript and fonts from the application, without a CDN or
Google Fonts request. Its local Readable copy imports Raleway WOFF2 files from
`static/vendor/raleway/`, preserving regular/bold weights and Unicode subsets.
Glyphicons remain served from the installed Flask-AppBuilder assets; Font Awesome
uses the matched local bundle described below. Licenses and source/update notes
are retained with the vendored files.
After updating assets, reload without cache (Ctrl+F5). Other themes retain their
existing stylesheet configuration.

The Plum navbar includes a Dark mode toggle. It follows the browser's system
preference until the user chooses a mode, then remembers that choice in local
browser storage. The palette also applies to new and expanded JSON viewers.
Dark mode is limited to the Plum templates; print styles keep the light palette.

All themes use the locally bundled official Font Awesome Free 6.7.2 CSS and
matching solid, regular and brand fonts. These replace FAB 4.8.1's older icon
assets at the same `/static/appbuilder/css/fontawesome/` and
`/static/appbuilder/css/webfonts/` URLs, retaining legacy icon classes. This fixes
Firefox's `Glyph bbox was incorrect; adjusting` warning from the old solid font;
it is separate from JavaScript loading or dark-mode control behavior. Provenance
and licenses are recorded in
[`static/vendor/fontawesome/README.md`](../webapp/app/static/vendor/fontawesome/README.md).
No dependency upgrade or configuration change is required. Restart the controller
after deployment and reload cached static assets (hard reload or clear the site
cache); any proxy/CDN cache for those existing URLs must also be refreshed.
Rolling back the application restores FAB's original assets; no database or
index changes are involved.

New configs default to `APP_THEME = "plum.css"` through
`webapp/config.py.template`; existing installations retain their selected theme.

### Persistent custom configuration, including report SMTP

`REPORT_SMTP_*` variables are not mapped from the environment by the current
Compose file/entrypoint. Configure SMTP through **Security → Plum Settings**, then
restart the affected processes; GUI overrides persist in `/plum/data/settings`.
Alternatively, use a complete config file mounted read-only. Saved GUI overrides
take precedence over its Plum settings. Keep the file outside the repository/build context. For an existing
installation, preserve its secret key and backend settings rather than replacing
them with template defaults.

For a new installation, create a host file from the template, then edit it:

```bash
mkdir -p /srv/plum-config
cp webapp/config.py.template /srv/plum-config/config.py
chmod 600 /srv/plum-config/config.py
```

Set at least the following values in that file, replacing placeholders with your
actual secrets and relay. Keep all other required template settings:

```python
SECRET_KEY = "replace-with-a-stable-random-secret"
MEILI_KEY = "same-master-key-as-compose-env"
MEILI_DATABASE_URI = "http://plum-meilisearch:7700"
KVROCKS_HOST = "plum-kvrocks"
KVROCKS_PORT = 6666
SQLALCHEMY_DATABASE_URI = "sqlite:////plum/data/app.db"
REPORT_SMTP_HOST = "smtp.example.org"
REPORT_SMTP_PORT = 587
REPORT_SMTP_FROM = "plum@example.org"
REPORT_SMTP_USER = "plum@example.org"
REPORT_SMTP_PASSWORD = "replace-with-relay-password"
REPORT_SMTP_USE_TLS = True
REPORT_SMTP_USE_SSL = False
```

The SQLite path is essential: it keeps the database on the existing persistent
volume. The mounted file is authoritative; the entrypoint skips environment
substitution, including Passive DNS values. To enable it in the mounted file,
set `PDNS_ENABLED = True` and both credentials.
Compose still needs `.env` for the Meilisearch service and initial admin creation.

Create `docker-compose.config.yml` alongside `docker-compose.yml` with this
override (no secrets in the override itself):

```yaml
services:
  plum-webapp:
    volumes:
      - type: bind
        source: /srv/plum-config/config.py
        target: /plum/webapp/config.py
        read_only: true
        bind:
          create_host_path: false
```

Validate the merged configuration, then start/recreate the webapp with both files:

```bash
test -f /srv/plum-config/config.py
docker compose -f docker-compose.yml -f docker-compose.config.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.config.yml up -d --build
```

Check the loaded non-secret setting without importing Flask or starting a scheduler:

```bash
docker compose -f docker-compose.yml -f docker-compose.config.yml exec plum-webapp \
  python -c 'import config; print(config.REPORT_SMTP_FROM)'
```

Use both Compose files for subsequent operations. After editing the host config,
recreate the webapp with `up -d --force-recreate plum-webapp` using those same
`-f` arguments; this also refreshes the bind mount after atomic file replacement.
Do not delete named volumes. Retain the previous config for rollback and verify
this procedure on a disposable deployment first. See [Reports](reports.md#smtp-settings)
for sender fallback, relay transport and delivery verification.

### Persistence

Data is stored in named Docker volumes that survive container restarts and rebuilds:

| Volume | Contents |
|---|---|
| `plum_data` | SQLite database (`app.db`) |
| `plum_jsons` | Scan result JSON files |
| `plum_exports` | Async export jobs |
| `plum_uploads` | Uploaded NSE files and other application uploads |
| `kvrocks_data` | Kvrocks indexed data |
| `meili_data` | Meilisearch index data |

To stop the stack without losing data:

```bash
docker compose down        # stops containers, keeps volumes
```

Do not add `-v`: it deletes the named data volumes. With a custom configuration,
keep using both `-f` arguments for this command as well.

### Connecting Plum-Agent

Plum-Agent runs as a separate Docker Compose stack. Because each stack gets its own isolated bridge network by default, the agent container cannot reach the Island `plum-webapp` service by name unless they share an external network.

The quick start already creates the shared network. If it is not present yet:

```bash
docker network create plum_net
```

This is declared as an external network in Plum-Island's `docker-compose.yml`.
Only `plum-webapp` joins `plum_net`; `plum-kvrocks` and `plum-meilisearch` do not.
Both backend services nevertheless publish host ports in the default Compose
file; external-network membership does not imply host-port isolation.

**In the Plum-Agent stack**, set the Island URL to the `plum-webapp` service name:

```bash
PLUM_ISLAND=http://plum-webapp:5000
```

Start both stacks (order does not matter):

```bash
# Plum-Island directory
docker compose up -d

# Plum-Agent directory
docker compose up -d
```

See the [Plum-Agent repository](https://github.com/D4-project/Plum-Agent) for agent installation and configuration.

## Runtime services

Plum Island expects:

- Kvrocks for indexed search structures
- Meilisearch for full scan result documents
- scanner agents able to fetch jobs from the web application

Application metadata is stored in a local SQLite database file managed by the web application setup/runtime. It does not require a separate database service installation.

### Scheduler startup and production limitations

The tracked `webapp/run.py` starts Flask's development server on port 5000 with
`debug=True`. The Docker entrypoint runs that same file. These are demo launchers,
not a production-safe WSGI/scheduler deployment recipe.

`webapp/app/__init__.py` imports the scheduler only when
`WERKZEUG_RUN_MAIN == "true"`, which normally identifies the development reloader's
child process. Importing `app` in an ordinary WSGI worker does not start scheduling.
Importing `app.scheduler` has side effects: it initializes backends and starts
APScheduler immediately. There is no shipped standalone scheduler launcher or
cross-process leader election. `max_instances=1` is per scheduler, not a lock
across web workers.

Do not enable the debugger in production or set `WERKZEUG_RUN_MAIN=true` on every
WSGI worker to work around this. A production deployment needs an explicit,
supervised single scheduler owner and web workers that do not start their own
schedulers. Implementing/testing that launcher and its shutdown lifecycle is
separate deployment work; this guide does not claim it is already provided.

On a controlled demo/test instance, verify startup and execution separately:

- one process logs scheduler startup and owns the interval jobs
  `network_enrichment`, `scan_orchestration` and `scheduler_maintenance`;
- after `SCHEDULER_DELAY` minutes, task logs show completed orchestration and
  maintenance ticks (including errors if a backend is unavailable);
- creating multiple web workers must not create multiple scheduler owners;
- stop/restart checks must not leave a second owner running.

Seeing the web UI or a `Scheduler Imported` log alone does not prove recurring
work executes. Verify process ownership and later task logs before enabling
agents or scheduled reports. No production-safe launcher is added by the
documentation correction.
