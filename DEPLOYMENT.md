# Deployment

## Current state: local / trusted-network use only

ASIF is currently run locally (Streamlit dashboards on `localhost:8501`, FastAPI on `localhost:8000`) and hasn't been hardened for public deployment — see [SECURITY.md](SECURITY.md) for specifics. Named API keys now gate agent registration/scanning and production monitoring (both the dashboard's "Agent Operations" page and the API), with per-key rate limiting and optional key expiration (see [SECURITY.md](SECURITY.md#rate-limiting)) - but that's still label-plus-secret access control, not RBAC, and CORS/error responses still need explicit configuration (`CORS_ALLOWED_ORIGINS`) before exposure beyond a trusted network. The threat catalog itself (`/threats`, `/stats`, Intelligence/Catalog dashboards) is intentionally public and unauthenticated.

## Running it today

```bash
# Dashboards
streamlit run dashboard/main.py

# API
python api/app.py   # 127.0.0.1:8000 by default (ASIF_API_HOST / ASIF_API_PORT); local only - see SECURITY.md

# One full collection now (every real, enabled source), then stop
python pipeline/process.py

# Planned collection, sources due only - see "Planned collection" below
scripts/run_collection.sh            # Linux/macOS
scripts\run_collection.ps1           # Windows

# Orchestrator: a long-running process with its own in-process schedule
python orchestrator.py
```

Installing `requirements.txt` can pull a different `pyarrow` build depending on your OS (Windows vs. macOS/Linux resolve to different pinned versions, for unrelated reasons) - see [CONTRIBUTING.md](CONTRIBUTING.md#platform-note-pyarrow-install-differs-on-macoslinux-vs-windows) if `pip install` tries to compile `pyarrow` from source instead of using a wheel.

If you expose any of these beyond your own machine, still put them behind a reverse proxy or VPN. The named API keys (see [SECURITY.md](SECURITY.md#authentication-named-api-keys)) protect agent registration/scanning and production monitoring, and are now also rate-limited per key and can be given an expiration (see [SECURITY.md](SECURITY.md#rate-limiting)) - but the Streamlit gate still doesn't re-check a key on every click within an already-unlocked session, and rate limiting is per-key only (no per-IP defense against guessing an unknown key, though 256-bit key entropy already makes that infeasible - see SECURITY.md). Treat network isolation as the primary defense and API keys as a second layer, not a replacement for one.

## Planned collection

`scripts/run_collection.ps1` (Windows) and `scripts/run_collection.sh` (Linux/macOS) run one collection and stop, for a task started by the system every night. Both go to the repository root and call `scripts/run_collection.py` with the project's `.venv` if there is one (`ASIF_PYTHON` chooses another interpreter). Nothing is created on the machine by the project: you create the task yourself, with the commands below.

What one run does:

- takes the shared database write lock for the whole run (`core.write_lock`);
- reads the collection journal (`collection_runs`) and collects only the sources that are due, through the pipeline (`trigger` = `scheduled`, recorded in the journal);
- writes everything it prints to `logs/collection_YYYYMMDD_HHMMSS.log` (never overwritten, never deleted by the script);
- never shows a key: keys are read from `config/.env.local` by the scrapers, never passed on the command line, and the values of environment variables named like a key (`KEY`, `TOKEN`, `SECRET`, `PASSWORD`) and GitHub token patterns are replaced by `***` on the console and in the log.

| Source (pipeline name) | Frequency | Collected again after |
|---|---|---|
| NVD, GHSA/OSV (`OSV`), EUVD, CISA KEV (`KEV`) | daily | 20 hours |
| MITRE ATLAS (`ATLAS`) | monthly | 28 days |

A source is due when its last successful collection (in the source counts of a finished run, not in its failed sources) ended at least that long ago, or never happened. A source that failed stays due and is tried again the next night; the others of the same run are not fetched again before their interval. The task runs every night: ATLAS is skipped on the nights it is not due. CVE, GitHub, ArXiv and CIRCL are not planned (by hand: `python pipeline/process.py --only CVE GitHub ArXiv CIRCL`). `--dry-run` says what is due and collects nothing.

| Exit code | Meaning |
|---|---|
| 0 | done, or nothing was due |
| 1 | the run failed (error in the log) |
| 3 | the write lock is taken (another collection or a maintenance script), or stale: nothing was collected |
| 4 | at least one source failed; the others were stored |

The task scheduler shows this code as the task's last result.

**Windows** (Task Scheduler, every night at 02:30 local time; replace the path):

```bat
schtasks /Create /TN "ASIF\Collecte planifiee" /SC DAILY /ST 02:30 /F /TR "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"C:\path\to\Agent_Security_Framework\scripts\run_collection.ps1\""
```

Created this way, the task runs only while you are logged on; to run it logged off, add `/RU <your account>` and let `schtasks` ask for the password (`/RP` without a value). Check it with `schtasks /Query /TN "ASIF\Collecte planifiee" /V /FO LIST` (field "Last Result"), run it once with `schtasks /Run /TN "ASIF\Collecte planifiee"`, remove it with `schtasks /Delete /TN "ASIF\Collecte planifiee"`.

**Linux** (cron, every night at 02:30 in the system time zone; `crontab -e`, replace the path):

```cron
30 2 * * * /path/to/Agent_Security_Framework/scripts/run_collection.sh >/dev/null 2>&1
```

The script keeps its own log in `logs/`, so cron's output is discarded. cron starts with a minimal `PATH`: without a `.venv` in the repository, set `ASIF_PYTHON` to the full path of the interpreter on the line (`ASIF_PYTHON=/usr/bin/python3 /path/to/.../run_collection.sh`).

Do not run the orchestrator (`python orchestrator.py`) at the same time: it has its own in-process schedule (every source, every day at 02:00 machine time, while the process runs) and the two would share the write lock. Its weekly maintenance (validation, deduplication, report) is not part of the planned collection.

The overview page shows an alert when the last successful collection (a run of status success) ended more than 48 hours ago, or when there is none (`collection_freshness` in `GET /v1/overview`).

## Async scans have no job persistence across a restart

`POST /scan` runs the actual test in a background thread of the API's own process (FastAPI `BackgroundTasks`), not a real job queue — deliberate, not built for this project's scale (see `core/scan_store.py`). The dashboard's "Run Scan" button runs synchronously in the Streamlit process instead, with the same underlying limitation: neither survives a restart mid-scan.

**If the API/dashboard process restarts while a `scan_results` row is `status='running'`, that scan is lost silently** — the row stays stuck at `running` forever, with no automatic recovery or resumption, and no built-in staleness detection (a `running` scan doesn't "time out" on its own). If you gate CI/CD on `GET /scan/results/{id}`, treat a `running` scan noticeably older than the expected scan duration as effectively failed and re-trigger it yourself — see [API_DOCUMENTATION.md](API_DOCUMENTATION.md#scan-endpoints) for the full status/`vulnerability_score` semantics.

## Planned

Docker/Kubernetes packaging, RBAC, and encryption at rest are on the roadmap (see [ROADMAP.md](ROADMAP.md)) but not implemented yet.
