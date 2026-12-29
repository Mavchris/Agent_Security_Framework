# Installation

ASIF runs on your own machine: a Python collection pipeline, a SQLite catalogue, a read-only API and a React front. Nothing is installed as a service, and no scheduled task is created.

## Requirements

- Python 3.11 and Git.
- Node.js 26 (`web/.nvmrc`), for the web front only.
- Optional: [Ollama](https://ollama.com), to scan a local model (see [docs/SCANNER.md](docs/SCANNER.md)).

The commands below are for Git Bash, macOS or Linux. In PowerShell, activate the environment with `.venv\Scripts\Activate.ps1`.

## 1. Code and dependencies

```bash
git clone https://github.com/Mavchris/Agent_Security_Framework.git
cd Agent_Security_Framework
python -m venv .venv
source .venv/Scripts/activate      # macOS / Linux: source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## 2. Keys (optional)

```bash
cp .env.example config/.env.local
```

Then edit `config/.env.local`. It is git-ignored: never commit it.

The only key the collection uses is `NVD_API_KEY` ([free, on request](https://nvd.nist.gov/developers/request-an-api-key)). With it, ASIF sends NVD one request every 0.6 s; without it, one every 6 s. Every source works without it, only more slowly. The keys of remote agents are covered in [docs/SCANNER.md](docs/SCANNER.md).

## 3. Databases

```bash
python scripts/init_databases.py
```

This creates every table in `data/`: the catalogue, the version ranges (empty for now), agents, scans, inventories, API keys. It needs no network. Running it again changes nothing.

`ASIF_DATA_DIR` and `ASIF_LOG_DIR` move the data and log folders.

## 4. First collection

```bash
python pipeline/process.py
```

The pipeline collects every enabled source, classifies the new rows, and stores each new vulnerability's affected version ranges. The component analysis needs these ranges.

- Ranges come from the OSV record of the vulnerability, or from the NVD and CNA records of its CVE.
- A row whose ranges could not be fetched stays "pending". The next collection tries it again.
- Each run makes at most `--ranges-max-calls` calls for ranges (default 300), split between NVD and CVE Services. With an NVD key that is about 10 minutes: the catch-up of 2026-12-28 made 1188 calls in 37 minutes. Without a key, NVD's 6-second spacing makes it roughly twice as long.
- A first collection brings in thousands of rows, so most of them start pending. They are caught up over the next runs, or in one run with a higher budget, for example `--ranges-max-calls 5000`.

`python pipeline/process.py --help` lists the options: `--only NVD OSV` to collect some sources only, `--db` to write a copy.

`scripts/maintenance/reload_affected_ranges_2026_12.py` and `backfill_ranges_2026_12.py` are historical one-time scripts for the database of December 2026. A new installation does not need them.

## 5. Later collections

```bash
python scripts/run_collection.py
```

This runs only the sources that are due (daily, weekly or monthly, see `core/collection_schedule.py`). `run_collection.sh` and `run_collection.ps1` call it. Starting it at fixed times, with cron or the Task Scheduler, is up to you.

## 6. API and web front

```bash
python -m api.app                  # http://127.0.0.1:8000, read-only /v1
```

In a second terminal:

```bash
cd web
npm ci
npm run build && npm run preview   # http://127.0.0.1:4173
```

The API listens on 127.0.0.1 only. `ASIF_API_PORT` changes its port, and `ASIF_API_URL` points the front at another API (see [web/README.md](web/README.md)). The `/v1` routes have no key: keep them local. See [SECURITY.md](SECURITY.md) before opening the API to a network.

The only route that writes, `/agents`, needs a named API key:

```bash
python scripts/maintenance/create_api_key.py my-label     # printed once, copy it
```

## 7. Scanning an agent

The scanner is a command line tool:

```bash
python scripts/scanner.py --help
```

[docs/SCANNER.md](docs/SCANNER.md) covers it: registering an agent, its inventory, running a scan and reading the report. Scan a test copy of an agent, never a production one.

## 8. Checks

```bash
python -m pytest -q
cd web && npm run lint && npm run typecheck && npm test
```

The tests use no network. The CI runs them on Linux and Windows, plus an install check on a Windows console without `PYTHONUTF8`.

## Optional: translation of non-English sources

`requirements.txt` does not install translation. CERT-FR (French) rows can be translated into English offline with Argos Translate, and so can CNVD and FSTEC rows if you turn those sources on (`--include-disabled`). It is a separate install because it brings PyTorch (about 1.5 GB):

```bash
pip install -r requirements-translation.txt
python scripts/maintenance/install_translation_models.py   # once, about 284 MB, offline afterwards
python scripts/maintenance/backfill_translations.py        # rows collected before the install
```

Without it, non-English rows keep their original text. See [DATA_SOURCES.md](DATA_SOURCES.md#translation-of-non-english-sources).

## Troubleshooting

- **`STOPPED: Database write lock ... is held by ...`**: another collection or maintenance script is writing. Wait for it to finish. Nothing was written.
- **`UnicodeEncodeError` on a Windows console**: please report it. Console output is meant to be ASCII-only, and the CI checks it.
- **A scan says « Analyse des composants indisponible : aucune plage chargée »**: no collection has stored any version range yet. Run a collection, then scan again.
- **PowerShell refuses to activate the environment**: run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

## Uninstall

Delete the folder. ASIF keeps its data in `data/` and `logs/`, or where `ASIF_DATA_DIR` and `ASIF_LOG_DIR` point. Keep `data/` if you want to keep the catalogue.
