# Deployment

## Local use only

ASIF runs on one machine: the API on `127.0.0.1:8000`, the web front, the collection and the scanner. It has not been hardened for a network:
- the `/v1` routes have no key, and they serve the catalogue and the scan reports;
- there are no user accounts and no roles;
- nothing is encrypted at rest.

See [SECURITY.md](SECURITY.md). If you must reach it from another machine, put it behind a VPN or a reverse proxy with its own authentication. Treat network isolation as the main defence and the API keys of `/agents` as a second layer.

## Running it

```bash
python -m api.app                          # API, 127.0.0.1:8000 (ASIF_API_HOST, ASIF_API_PORT)
cd web && npm run build && npm run preview # web front, 127.0.0.1:4173
python pipeline/process.py                 # one full collection now, then stop
scripts/run_collection.sh                  # planned collection, sources due only (Linux/macOS, Git Bash)
```

```powershell
scripts\run_collection.ps1                 # planned collection, Windows
```

Installation: [INSTALLATION.md](INSTALLATION.md). Day-to-day use: [USAGE_GUIDE.md](USAGE_GUIDE.md).

## Planned collection

`scripts/run_collection.ps1` (Windows, Task Scheduler) and `scripts/run_collection.sh` (Linux/macOS cron, or Git Bash on Windows) run one collection and stop, for a task started by the system every night. Both go to the repository root, whatever the current folder, and call `scripts/run_collection.py`. Nothing is created on the machine by the project: you create the task yourself, with the commands below.

**Which Python.** The scripts take the first interpreter that runs *and* imports the project's dependencies (`requests`, `dotenv`):

1. `ASIF_PYTHON`, if set (and nothing else: an unusable `ASIF_PYTHON` stops the run);
2. the project environment: `.venv\Scripts\python.exe` (Windows), `.venv/bin/python` (Linux/macOS);
3. the Python launcher `py -3`;
4. `python3`, then `python`.

The Microsoft Store shortcuts (`WindowsApps\python.exe`, `python3.exe`, which print "Python was not found") fail this check and are skipped. If none works, the script stops with exit code 5 and says what it tried and how to create the environment (`python -m venv .venv` then `pip install -r requirements.txt` with the environment's interpreter). Every log starts with the interpreter used (`Python: ...\.venv\Scripts\python.exe (3.11.9)`): read it after the first scheduled run to check the task used the right one. Run by hand:

```bash
bash scripts/run_collection.sh --dry-run        # Git Bash or Linux/macOS
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\run_collection.ps1 --dry-run
```

What one run does:

- takes the shared database write lock for the whole run (`core.write_lock`);
- reads the collection journal (`collection_runs`) and collects only the sources that are due, through the pipeline (`trigger` = `scheduled`, recorded in the journal);
- writes everything it prints to `logs/collection_YYYYMMDD_HHMMSS.log` (never overwritten, never deleted by the script);
- never shows a key: keys are read from `config/.env.local` by the scrapers, never passed on the command line, and the values of environment variables named like a key (`KEY`, `TOKEN`, `SECRET`, `PASSWORD`) and GitHub token patterns are replaced by `***` on the console and in the log.

| Source (pipeline name) | Frequency | Collected again after |
|---|---|---|
| NVD, GHSA/OSV (`OSV`), EUVD, CISA KEV (`KEV`), CIRCL | daily | 20 hours |
| GitHub, ArXiv, CVE | weekly | 6 days 20 hours (every 7th night) |
| MITRE ATLAS (`ATLAS`) | monthly | 28 days |

A source is due when its last successful collection (in the source counts of a finished run, not in its failed sources) ended at least that long ago, or never happened. A source that failed stays due and is tried again the next night; the others of the same run are not fetched again before their interval. The task runs every night: the weekly and monthly sources are skipped on the nights they are not due. Every enabled source is planned; disabled ones never are. `--dry-run` says what is due and collects nothing. NVD starts each run 2 days before the end of the last one (CVEs indexed late); EUVD reads every page of each search, up to 1000 results per search (500 until 2026-12-24) (`ASIF_EUVD_MAX_PER_QUERY`, or `--euvd-max-per-query` for `pipeline/process.py`), and says when a search had more.

| Exit code | Meaning |
|---|---|
| 0 | done, or nothing was due |
| 1 | the run failed (error in the log) |
| 3 | the write lock is taken (another collection or a maintenance script), or stale: nothing was collected |
| 4 | at least one source failed; the others were stored |
| 5 | no usable Python found (message on the error output; nothing was run) |

The task scheduler shows this code as the task's last result.

**Windows** (Task Scheduler, every night at 02:30 local time; replace the path):

```bat
schtasks /Create /TN "ASIF\Collecte planifiee" /SC DAILY /ST 02:30 /F /TR "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"C:\path\to\Agent_Security_Framework\scripts\run_collection.ps1\""
```

The task starts in `C:\Windows\System32` with no environment activated: the script finds the repository from its own path and uses `.venv\Scripts\python.exe` (checked this way on 2026-12-23: the log's first lines name that interpreter). To force another one, create the task with `cmd /c "set ASIF_PYTHON=C:\full\path\python.exe&& powershell.exe ..."` instead.

Created this way, the task runs only while you are logged on; to run it logged off, add `/RU <your account>` and let `schtasks` ask for the password (`/RP` without a value). Check it with `schtasks /Query /TN "ASIF\Collecte planifiee" /V /FO LIST` (field "Last Result"), run it once with `schtasks /Run /TN "ASIF\Collecte planifiee"`, remove it with `schtasks /Delete /TN "ASIF\Collecte planifiee"`.

**Linux** (cron, every night at 02:30 in the system time zone; `crontab -e`, replace the path):

```cron
30 2 * * * /path/to/Agent_Security_Framework/scripts/run_collection.sh >/dev/null 2>&1
```

The script keeps its own log in `logs/`, so cron's output is discarded. cron starts with a minimal `PATH`: without a `.venv` in the repository, set `ASIF_PYTHON` to the full path of the interpreter on the line (`ASIF_PYTHON=/usr/bin/python3 /path/to/.../run_collection.sh`).

The overview page shows an alert when the last successful collection (a run of status success) ended more than 48 hours ago, or when there is none (`collection_freshness` in `GET /v1/overview`).

## Not provided

No Docker or Kubernetes packaging, no user accounts or roles, no encryption at rest. See [ROADMAP.md](ROADMAP.md).
