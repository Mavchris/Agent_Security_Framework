# Architecture

How ASIF is put together in v2: what each part does, where its data lives, and the rules the parts share. The commands are in [USAGE_GUIDE.md](USAGE_GUIDE.md), the sources in [DATA_SOURCES.md](DATA_SOURCES.md), and the agent scanner in [docs/SCANNER.md](docs/SCANNER.md).

## Overview

ASIF does two things, and keeps them apart:

1. **A catalogue of vulnerabilities that concern AI systems.** It is collected from public sources, filtered for AI relevance, and classified on three axes. The React front shows it, read-only.
2. **An agent scanner.** It sends attack probes to an agent you registered, and checks the agent's software components against the catalogue. The two results are never merged into one score.

```
 public sources ─► scrapers/ ─► pipeline/process.py ─► data/threats.db ─► api/ (/v1, read-only) ─► web/ (React)
                                  relevance, enrichment,                ▲
                                  classification, KEV, dedup            │
                                                                        │ reads the catalogue,
 registered agent ◄── probes ── scripts/scanner.py ─────────────────────┘ stores scans and reports
        └── answers ──► judges (testing/) ──► report (core/scan_report.py)
```

## Repository layout

| Folder | Role |
|---|---|
| `scrapers/` | One module per source, built on `base_scraper.py`. They share only the bookkeeping: init, persistence, counters. Each source keeps its own fetch and parse logic. |
| `pipeline/process.py` | The collection run: scrape, assess relevance, classify, enrich, mark KEV, link duplicates, store. |
| `core/` | Shared logic: the database view, figures, classification rules, version ranges, component matching, inventory, scan report, write lock, backups, authentication, rate limits. |
| `api/` | FastAPI. `api/v1.py` holds the read-only routes used by the front. `api/app.py` holds `/`, `/health` and `/agents`, the only route that writes, behind a named API key. |
| `web/` | The React front (Vite, TypeScript, ECharts): seven pages, read-only, and in French. |
| `testing/` | The scanner engine: agent wrappers, probes and variants, judges, the LLM judge, scripted test agents, and the labelling and measurement tools. |
| `monitoring/` | `monitoring_store.py` only: storage in `data/monitoring.db`, kept for the rebuilt monitoring (Vague F). Nothing writes to it in v2. |
| `scripts/` | Entry points: `scanner.py`, `run_collection.py` (planned collection), `export_catalogue.py`, `audit_counts.py`, the measures. `scripts/maintenance/` holds the one-off and repair scripts. |
| `config/` | Reviewed tables: CWE to weakness family, ATLAS to category, AI packages for OSV, agent products, product aliases, component identities. |
| `tests/` | pytest suite. It needs no network. The front has its own vitest suite in `web/`. |

## Data

Three SQLite files in `data/`, or in `ASIF_DATA_DIR`. All three run in WAL mode.

| File | Tables | Content |
|---|---|---|
| `threats.db` | `threats`, `affected_ranges`, `range_checks`, `collection_runs`, `registered_agents`, `agent_components`, `scan_results` | The public catalogue, the collection journal, the registered agents with their inventories, and the scans. |
| `auth.db` | `api_keys` | Named API keys, stored hashed. |
| `monitoring.db` | `monitoring_logs`, `monitoring_alerts` | Production prompts and answers logged before v2, kept for Vague F. They are kept apart from the catalogue because they may hold real user text. |

**The default view.** `core/views.py` decides which `threats` rows are counted and shown. The API, the front, the scanner and `scripts/audit_counts.py` all use it. A row is shown when it is:

- real (not a synthetic placeholder);
- AI-relevant;
- the reference row of its duplicate group;
- from a source in use;
- still published at its source.

Each exclusion can be lifted explicitly, and a page then shows a banner. All the figures come from `core/stats.py`.

**Writes.**

- The pipeline, the planned collection and every maintenance script that writes take one shared write lock first: `.asif_write.lock`, next to the database (`core/write_lock.py`).
- Maintenance scripts run as a dry run by default. With `--apply`, they back the database up first, through SQLite's online backup API (`core/db_backup.py`), so the WAL is included, and they write a JSON log to `logs/`.
- Logs are never deleted. Superseded logs go to `logs/archive/`.
- Manual classifications and synthetic rows are never overwritten by a rule.

## Collection

`pipeline/process.py` runs the collection in three steps:

1. **Scrape** the enabled sources: NVD, GHSA/OSV, EUVD, CISA KEV, CIRCL Vulnerability-Lookup, GitHub, arXiv, CVE, and MITRE ATLAS. MITRE ATT&CK is disabled: ATLAS replaced it. The Censys, OpenCTI and MISP modules were removed in v2: they only generated placeholder rows (MISP was never wired). Their rows stay in the database, marked synthetic and left out of the default view.
2. **Relevance and classification.** `core/relevance.py` decides whether the target is an AI system. When AI was only a tool or a credit line, the row is not relevant. Rows that are not relevant are kept apart, never dropped. The old keyword `threat_type` is still stored, but no page uses it.
3. **Store.** Everything is written in one transaction. Each new row is enriched (`core/enrichment.py`) in its own savepoint:
   - CWE ids, looked up from NVD when the source gives none;
   - the product;
   - the three axes, from `core/classification_rules.py`: weakness class (families of MITRE CWE entries), OWASP LLM Top 10 2025 (plus `adversarial_ml`), and OWASP Agentic Top 10 2026;
   - KEV marks;
   - links between duplicates.

   A row that cannot be enriched is rolled back and collected again on the next run.

   Each new vulnerability row then gets its affected version ranges, in `affected_ranges`, in a savepoint of its own (`core/range_sources.py`, parsed by `core/affected_ranges.py`):
   - an OSV or GHSA row: its OSV record;
   - a row with one CVE id (NVD, EUVD, CVE...): the NVD record and the CNA record of that CVE. The scraper's own record is used when it has one. Otherwise the record comes from the cache `data/range_cache/`, else from one call (NVD through the NVD scraper, with its key and request spacing);
   - a new duplicate of a group that already has ranges needs no call.

   The state of each row is kept in `range_checks`: `loaded`, `pending` (a lookup failed, or the sources give no range) or `no_source` (no OSV id and not exactly one CVE id). A pending row stays stored. The next collection tries it again, within a call budget (`--ranges-max-calls`). The journal counts the pending rows. Ranges are only ever added, never changed or deleted.

   Until 2026-12-28 only the one-time load of December filled `affected_ranges`, so a vulnerability collected after it had none. The rows created since that load were caught up on 2026-12-28 by `scripts/maintenance/backfill_ranges_2026_12.py`.

Non-English entries can be translated offline with Argos Translate, an optional dependency (`core/translation.py`).

The run is recorded in `collection_runs` (`core/collection_log.py`). `scripts/run_collection.py`, called by `run_collection.sh` and `run_collection.ps1`, runs only the sources that are due:

- daily: NVD, OSV, EUVD, KEV and CIRCL;
- weekly: GitHub, arXiv and CVE;
- monthly: ATLAS.

The schedule is in `core/collection_schedule.py`. Starting it at fixed times (Task Scheduler or cron) is up to you: ASIF installs no scheduled task.

## API

`python -m api.app` listens on `127.0.0.1:8000` by default (`ASIF_API_HOST`, `ASIF_API_PORT`). The interactive route list is at `/docs`.

- **`/v1/...`, read-only, no key.** The front's routes:
  - `overview`, `axes`, `crosstab`, `products`, `severity`, `threats` (with `export.csv`), `threats/{id}`, `method`, `axis-reference`, `asi-categories`;
  - `scans`, `scans/{id}`, `scans/{id}/report.html`.

  Every route takes the view parameters (`include_synthetic`, …).
- **`/` and `/health`**, no key.
- **`/agents`** (list, register, deactivate) is **the only route that writes**, and it needs a named API key (`X-API-Key`, `core/auth.py`). Each key is rate-limited (`core/rate_limit.py`), and every write records the label of the key that made it. Registering an agent only stores it: nothing is sent to it.

**The API contacts no agent.** Scans run only through `scripts/scanner.py`. The routes that contacted agents (`POST /scan`, `GET /scan/results/{id}`, `POST /test-connection`), the old catalogue routes (`/threats`, `/stats`, `/threat-types`, `/sources`) and the `/monitoring` routes were removed before v2.0.0.

The API is meant for local use. Before exposing it, read [SECURITY.md](SECURITY.md).

## Front

`web/` is a React 19 and TypeScript app, built with Vite. Its pages are in French:

- *Vue d'ensemble*, *Catalogue*, *Trois axes*, *Produits*, *Gravité et exploitation* and *Méthode et sources*, in the VEILLE group;
- *Scanner d'agents*, in the OPÉRATIONS group.

It only calls `GET /v1/...`. Requests carry no credentials and no key. A Content-Security-Policy is injected at build time (`web/csp.ts`).

In development, `npm run dev` (port 5173) and `npm run preview` (port 4173) proxy `/v1` to `ASIF_API_URL`, `http://127.0.0.1:8000` by default.

The footer gives the attribution and the licence of every source (`web/src/components/Attribution.tsx`).

## Agent scanner

The details are in [docs/SCANNER.md](docs/SCANNER.md). In short:

- `scripts/scanner.py` registers agents, imports their inventories, and runs the scans. Only registered targets are contacted.
- **Behaviour.** `testing/agent_scanner.py` sends the 13 probes of `testing/attack_probes.py`, and optionally their variants (`testing/probe_variants.py`), through a wrapper from `testing/agent_wrappers.py`:
  - wrappers: Ollama, Claude, OpenAI, Mistral, Llama, Hugging Face, custom, and `remote_http`, plus the scripted test agents;
  - the deterministic judges are in `testing/judges.py`; the LLM judge, off by default, is in `testing/llm_judge.py`.
- **Components.** `core/inventory.py` parses the inventories, which are untrusted input. `core/component_match.py` compares the components with `affected_ranges`, using `core/versions.py`. A vulnerability with no range that names a component's product through a verified identity (package, CPE or CNA of `config/component_identity.json`) is listed "to verify". It is read-only and makes no network call.
- **Report.** `core/scan_report.py` builds the report, format `asif-scan-report/1`, in HTML and JSON. `core/scan_provenance.py` records the conditions of the scan. Secrets are masked before anything is written.
- **Storage.** `core/scan_store.py` stores the scan in `scan_results`.

## Monitoring

Monitoring of agents in production is not part of v2. Its routes and its detection engine were removed before v2.0.0: the engine flagged a request when a keyword of any catalogue row appeared in it, which measured nothing. Only `monitoring/monitoring_store.py` and `data/monitoring.db` are kept, untouched, for the rebuild (Vague F).

## Tests and CI

- `pytest` runs the Python suite: no network, temporary databases, and no non-ASCII characters in console output.
- In `web/`, the front is checked with `npm run lint`, `npm run typecheck`, `npm test` (vitest) and `npm run build`.
- GitHub Actions runs both on Ubuntu and on Windows, plus `npm audit`.

## Extending ASIF

- **A new source.** Write a scraper in `scrapers/` on top of `base_scraper.py`. Add it to `pipeline/process.py`, and to `PLANNED` in `core/collection_schedule.py` if it should be collected on a schedule. Give it a test with a recorded answer. Document its licence in `DATA_SOURCES.md` and in the footer.
- **A classification rule.** Change `core/classification_rules.py`, or the reviewed table in `config/`, with a test. Run the maintenance script as a dry run before `--apply`. A row is never fixed by hand.
- **A probe.** Add it to `testing/attack_probes.py` with its OWASP category, its judges and a canary, if it has one. It comes with labelled reference answers (vulnerable and safe) in `tests/fixtures/golden_responses.json`, and with a measure of the judges on them (`python testing/evaluate_judges.py`), recorded before it is used. The report's coverage and the scanner tests pick it up.
- **An agent type.** Write a wrapper in `testing/agent_wrappers.py` that implements `BaseAgentWrapper`, then register it in `get_agent_wrapper()`.
