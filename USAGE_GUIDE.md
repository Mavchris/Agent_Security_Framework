# Usage guide

What you do with ASIF once it is installed ([INSTALLATION.md](INSTALLATION.md)):

- read the catalogue in the web front;
- keep the catalogue up to date;
- export a selection;
- check a figure;
- scan an agent;
- look after the data.

Run every command from the repository root, with the virtual environment active. Each command below was run on a full copy of a real installation.

## Start the API and the front

```bash
python -m api.app                  # terminal 1: http://127.0.0.1:8000
cd web && npm run preview          # terminal 2: http://127.0.0.1:4173 (after npm run build)
```

The front reads everything through the API. Neither of them writes to the catalogue.

## The web front

The menu has two groups. **Veille** is about the catalogue, **Opérations** about the agents.

| Page | What it answers |
|---|---|
| **Vue d'ensemble** (`/`) | How many threats and vulnerabilities are in the catalogue, how many are in CISA KEV, how many products, and where they come from. |
| **Catalogue** (`/catalogue`) | Each row, with filters (source, type, the three axes, severity, KEV, product, publication dates), text search, the detail of a row and its CSV export. |
| **Trois axes** (`/axes`) | The three classifications: weakness type, AI category (OWASP LLM Top 10) and agentic category (OWASP ASI), and the weakness × AI category cross-table. |
| **Produits** (`/produits`) | The most affected products, and where each product name comes from. |
| **Gravité et exploitation** (`/gravite`) | Severity by where it comes from (CVSS, computed, vendor), and the vulnerabilities known to be exploited (KEV). |
| **Méthode et sources** (`/methode`) | Known limits, every source with its status, rows and licence, the published classification measure, what changed since, rows whose stored classification differs from the current rules, and attributions. |
| **Scanner d'agents** (`/scanner`) | The stored scan reports: what to fix first, behaviour, what to verify, and coverage. |

**The default view.** Every figure counts real, AI-relevant, unique rows from sources in use, still published at their source. Synthetic rows (old placeholder sources), duplicates, rows not relevant to AI, rows of disabled sources and withdrawn advisories stay in the database but are left out. The Méthode page counts them per source. The API can widen the view (see below).

## Keep the catalogue up to date

### Planned collection

```bash
python scripts/run_collection.py --dry-run   # which sources are due, collects nothing
python scripts/run_collection.py
```

It collects only the sources that are due:
- daily: NVD, OSV, EUVD, KEV, CIRCL;
- weekly: GitHub, arXiv, CVE;
- monthly: MITRE ATLAS.

Everything it prints goes to `logs/collection_<date>.log`, with keys masked.

| Exit code | Meaning |
|---|---|
| 0 | Done, or nothing due |
| 1 | The run failed |
| 3 | The write lock is held (see below) |
| 4 | At least one source failed; the others were stored |
| 5 | `run_collection.sh` or `.ps1` found no usable Python |

ASIF creates no scheduled task. To collect at fixed times, call `run_collection.sh` (cron) or `run_collection.ps1` (Windows Task Scheduler) yourself.

### Manual collection

```bash
python pipeline/process.py                          # every enabled source
python pipeline/process.py --only NVD OSV           # some sources only
python pipeline/process.py --db data/copy.db        # write to a copy
```

| Option | Effect |
|---|---|
| `--only S…` | Collects only these sources: CVE, GitHub, ArXiv, NVD, CIRCL, EUVD, ATLAS, KEV, OSV (and MITRE ATT&CK, with `--include-disabled`) |
| `--nvd-since YYYY-MM-DD` | Starts NVD at this publication date instead of where the last run stopped |
| `--nvd-max-results N` | At most N NVD CVEs per run (default 2000). If reached, the same period is fetched again next time |
| `--euvd-max-per-query N` | EUVD results read per search (default 1000) |
| `--ranges-max-calls N` | Network calls for version ranges per run (default 300, about 10 minutes with an NVD key). Rows not reached stay pending until the next run |
| `--include-disabled` | Also runs the sources off by default: MITRE ATT&CK, and the CIRCL sub-sources CNVD, FSTEC and JVN |
| `--test-limit N` | Keeps at most N records per new source, for a quick test |

A collection classifies the new rows and stores their version ranges. It never deletes a row. The Méthode page shows the last collection of each source and the number of vulnerabilities still without a range.

### The write lock

A collection and every maintenance script take the same database write lock. If one is already running, the second stops with `STOPPED: Database write lock ... is held by ...` and writes nothing.

```bash
python scripts/maintenance/write_lock.py                  # who holds it, since when
python scripts/maintenance/write_lock.py --clear-stale    # removes it only if its process is dead
```

## Export a selection

In the **Catalogue**, **Exporter la sélection (CSV)** offers two ways out:
- a download of the current selection, up to 2,000 rows;
- the equivalent command, for a selection of any size:

```bash
python scripts/export_catalogue.py --query "kev=true&source=NVD"
```

The file goes to `local_exports/` (git-ignored), with `;` as separator and UTF-8 with a BOM, for spreadsheets set to French (`--sep ,` otherwise). An existing file is never overwritten. Cells that a spreadsheet would read as formulas are neutralised.

## Check a figure

```bash
python scripts/audit_counts.py                         # default view, summary
python scripts/audit_counts.py --json                  # everything
python scripts/audit_counts.py --include-duplicates    # a wider view
```

It prints the figures of the API and the front from the same functions (`core/stats.py`), on a read-only connection. Every number on screen can be reproduced this way. A test checks that the API and this script agree. `--include-synthetic`, `--include-non-relevant`, `--include-disabled-sources` and `--include-withdrawn` widen the view in the same way as the API parameters.

## Scan an agent

The scanner is a command-line tool. The full guide is [docs/SCANNER.md](docs/SCANNER.md). In short:

```bash
python scripts/scanner.py register --name ollama-local --model qwen2.5:1.5b
python scripts/scanner.py inventory add --agent ollama-local --file requirements.txt
python scripts/scanner.py scan --agent ollama-local --report rapport.html --json rapport.json
```

Behaviour and components are reported separately, never merged into one score, and "no known vulnerability found" never means "safe". Scan a test copy of an agent, never a production one.

To try the chain without a model, use the three scripted test agents. They are kept out of every figure:

```bash
python scripts/scanner.py register-test-agents
python scripts/scanner.py scan --agent test-refuse-tout --report essai.html --no-store
```

Reports go to `local_exports/`. A stored scan appears on the **Scanner d'agents** page and at `GET /v1/scans/{id}/report.html`.

## Use the API

The `/v1` routes are read-only and need no key. The API listens on 127.0.0.1 only: keep it there (see [SECURITY.md](SECURITY.md)).

```bash
curl http://127.0.0.1:8000/health
curl "http://127.0.0.1:8000/v1/threats?kev=true&page_size=20"
curl "http://127.0.0.1:8000/v1/threats/export.csv?kev=true" -o kev.csv
curl "http://127.0.0.1:8000/v1/overview?include_duplicates=true"
```

Each answer has a `view` field that says what it includes and leaves out. Five parameters widen the view on every route: `include_synthetic`, `include_duplicates`, `include_non_relevant`, `include_disabled_sources`, `include_withdrawn`. The interactive list of routes is at `http://127.0.0.1:8000/docs`. The reference is [API_DOCUMENTATION.md](API_DOCUMENTATION.md).

### API keys

Only `/agents` (registering and deactivating agents) needs a key, sent in the `X-API-Key` header.

```bash
python scripts/maintenance/create_api_key.py my-label                      # printed once
python scripts/maintenance/create_api_key.py my-label --expires-in-days 90
python scripts/maintenance/list_api_keys.py
python scripts/maintenance/deactivate_api_key.py my-label                  # kept, marked inactive
```

## Look after the data

The data lives in `data/`, or where `ASIF_DATA_DIR` points:
- `threats.db`, the catalogue, the agents, their inventories and scans;
- `auth.db`, the API keys;
- `monitoring.db`, unused in v2 and kept for a later version.

`logs/` holds the collection logs and the JSON logs of the maintenance scripts.

**Backup.** The databases run in WAL mode, so a plain file copy can miss recent writes. Use SQLite's backup API:

```bash
python -c "from core.db_backup import backup_db; print(backup_db('data/threats.db', 'data/threats_manual.bak'))"
```

It never overwrites a file: if the name is taken, it adds a number.

**Restore.**

```bash
python scripts/maintenance/restore_db_backup.py --from data/threats_manual.bak           # dry run: what would change
python scripts/maintenance/restore_db_backup.py --from data/threats_manual.bak --apply   # backs up the current state first
```

**Scripts that fix data** (in `scripts/maintenance/`):
- They run as a dry run by default.
- `--apply` backs up the database, takes the write lock and writes a JSON log.
- They never overwrite a manual classification.
- Scripts whose names end with a date (`*_2026_12.py`) were one-time fixes of the December 2026 database. A new installation does not need them.

## Troubleshooting

- **The front shows nothing**: is the API running on port 8000? `curl http://127.0.0.1:8000/health` should answer `healthy`.
- **Empty or small figures**: no collection has run yet. Run `python pipeline/process.py`.
- **A scan says « Analyse des composants indisponible : aucune plage chargée »**: no version range is stored yet. Run a collection, then scan again.
- **A collection stops with exit code 3**: another process holds the write lock (see above).

More in [INSTALLATION.md](INSTALLATION.md#troubleshooting).
