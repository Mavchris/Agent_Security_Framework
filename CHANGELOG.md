# Changelog

## v2.0.0, unreleased

Draft kept up to date with each batch of the dashboard overhaul (Vague D1, part 5).
The version number, the `v2.0.0` tag and the release come once every part 5 page
is done; the documentation is rewritten just before the tag.

### Read-only data layer and API

- Default view (`core/views.py`): real, relevant, unique rows from active sources;
  each exclusion can be lifted explicitly, and every figure says which view it uses.
- Shared statistics (`core/stats.py`) behind the API, the dashboards and
  `scripts/audit_counts.py`: one source of truth, tested against each other.
- Read-only `/v1` routes, local by default: overview, axes, crosstab, products,
  severity, paginated catalogue, one record, collection journal.
- Catalogue: text search on identifier, title, description and product;
  publication period with checked dates (both days included); CSV download of a
  selection (`GET /v1/threats/export.csv`, at most 2,000 rows, formulas
  neutralised) and `scripts/export_catalogue.py` for a full export.
- French notes for the ATLAS map and the agent product descriptions
  (`why_fr`, `products_fr`), returned as `notes_fr` with a record.
- Product keys (`config/product_aliases.json`, `core/product_aliases.py`):
  raw names proven to be one project counted once, generic names used by
  different vendors split by vendor (`mcp_server`, `cli`, `inspector`,
  `aws-mcp-server`, `mcp server for wordpress`). AutoGPT Platform joined
  (`autogpt`, `autogpt_platform`, `autogpt-platform-beta`: same repository and
  platform releases), AutoGPT Classic kept apart. 829 raw names give 775
  distinct products. The database keeps the raw name. The overview tile,
  `/v1/products` and the catalogue's product filter use the same keys.
- `/v1/products`: raw names with vendor and ecosystem for each product, a
  `display` name without the package-ecosystem prefix (kept only when two
  products would read the same; none do today), `product` (one product in
  full), at most 50 exclusions.
- Catalogue rows carry a `summary` (start of the description, Markdown removed,
  cut on a whole word); a record gives `product_key` and `product_ecosystem`.

### Front (React, `web/`)

- Overview page: tiles, nature of threats, OWASP LLM, CWE families, agent risks,
  content by item type, sources; attributions; small-screen menu.
- Catalogue page: filters kept in the URL, quick filters, advanced filters
  (period, confidence per axis, marker), detailed card explaining the three axes
  with French reasons and a technical detail, linked duplicates, CSV export.
- Catalogue: "Type de faille" column, a clean summary instead
  of truncated NVD titles, short default labels, "Lire la suite" on long
  descriptions, item type in the singular in the card, raw name and ecosystem of
  the product; on small screens, filters folded behind one button with their
  count and the card full screen (Escape closes it).
- Products page: distinct products, share of the first,
  ranking chart and table, raw names of a product with ecosystem and vendor,
  exclusion of a product with a visible banner (kept in the URL), link to the
  catalogue filtered on that product.
- Product names shown without their package-ecosystem prefix in the Catalogue
  and the Products page (`pypi/torch` -> `torch`); the card keeps the raw name
  and the ecosystem.
- The catalogue card grows with its content (no inner scrolling, nothing cut
  off); the product card is wider, aligned at the top, without words broken
  in the middle; the card's link to the Products page uses the theme colour.
- Gravité et exploitation page (/gravite): severity split by
  its source (published CVSS, CVSS computed from the vector, vendor, estimated,
  not applicable, unknown; every source listed, even when empty), no average
  anywhere; other item types counted apart; the KEV vulnerabilities with
  product, date added and ransomware use, each opening its card (kept in the
  URL). The overview's KEV tile leads to the page. `/v1/severity` gives
  `sources`, `other_item_types` and the KEV `items`. Severities use one blue
  from light to dark (critical darkest), apart from the KEV red; "none" is a
  neutral grey and "unknown" a grey hatching; the ramp passes the palette
  validator (one hue, monotone lightness, lightest step 2.06:1 on white).
- Tile labels stay in one piece ("EXPLOITÉES (KEV)").
- Card descriptions: Markdown headings of the source text ("### Impact")
  become sub-headings, `**bold**` and inline code are rendered (as React
  elements, never injected HTML); no raw "###", "**" or backticks left.
- Trois axes page (/axes): one tab per axis (type of flaw /
  CWE, AI category / OWASP LLM 2025, agent risk / OWASP Agentic 2026, kept in
  the URL), short labels with the official names, our own definitions and
  links to the standards; every id of the standard listed, those without a
  vulnerability too; out-of-category values in their own table ("faille
  classique" included on the AI axis); each bar split by confidence (low
  hatched) and the low-confidence share per axis and per value; the CWE
  entries of each weakness family, linked to MITRE; a crosstab weakness type
  x AI category (log-scale blue, sticky first column). Every bar, count, cell
  and header opens the Catalogue filtered on its values (vulnerabilities only).
- `/v1/axes` gives each value's confidence split
  (`by_confidence`); new static `/v1/axis-reference` (core/taxonomy.py:
  standards, official names, links, licences, CWE entries per family).
- The overview's agent figures count vulnerabilities only, like the Trois axes
  page and the agent chart (316 agent-specific across every item type became
  281 vulnerabilities; other item types linked to an agent stay listed apart
  in `agents.by_item_type`); a test checks both agree.
- Card descriptions: Markdown links become links (http and https only, opened
  in a new tab, `rel="noopener noreferrer nofollow"`) or plain text, never raw.
- Percentages keep their sign on the same line (no-break
  space before "%"); attribution adds MITRE CWE.
- Méthode et sources page (/methode): sources by status
  (kept, filtered, disabled, dropped) with licence (checked, or marked "à
  vérifier"), frequency (read from the planned collection), last collection from the journal and rows (in the
  view and in all); the published measure (32/40, 95 % interval 65 to 90 %,
  per axis, its limits); the changes made after it; the rule-drift counter
  (cached per state of the database); known limits; attributions.
  `GET /v1/method`, `core/method.py`, `core.stats.method`.
- CI front job on Linux and Windows (tests, lint, typecheck, build, audit).

### Classification and collection

- Agent category (OWASP Top 10 for Agentic Applications 2026) computed at
  collection time for new rows.
- New strong agent signal, "automatic execution decided by the model"
  (commands run automatically on the model's decision, with a model, an LLM or
  a prompt injection in the text, without the word "agent"); changes 4 rows
  (NVD-CVE-2026-30304, 30306, 30308, 30310). Change made after the test
  measurement; the agent axis is not part of the published 32/40.
- 57 EUVD rows classified before their CWE was loaded
  rewritten on the weakness and AI axes with `--refresh --only` (37 weakness
  class changes, 6 AI category changes), then the 3 agent-axis rows that
  follow from the new AI category; backups, logs, second passes 0. The
  rule-drift counter is 0 on the three axes. Change made after the test
  measurement.
- A weakness class `other` is never high confidence: capped at medium (even a
  specific CWE entry mapped to `other`, such as CWE-829, does not name the
  flaw); 126 rows rewritten (confidence only), backup, log, second pass 0.
  Change made after the test measurement; the 32/40 is unchanged (classes do
  not move). `classify_2026_12.py --only <id>` limits a run to approved rows.
- `classify_asi_2026_12.py --refresh` (recompute rows already classified by the
  rules, never manual ones) and `--only <id>` (limit a run to approved rows).
- 20 more rows whose stored agent category predated the
  current rules rewritten with `--refresh --only` (15 change category, all
  from `not_applicable`: 11 -> `not_agent_specific`, 2 -> ASI02, 1 -> ASI05,
  1 -> ASI04; 5 keep it with an updated reason or confidence); backup, log,
  second pass 0 over every rule-classified row. Change made after the test
  measurement.
- `core.stats.rule_drift()` and `scripts/audit_counts.py`
  count, per axis, the rows whose stored classification (value, method,
  confidence) differs from the current rules, over every non-synthetic row
  classified by the rules and within the view; manual and unclassified rows
  are counted apart. For the Méthode et sources page.
- Planned collection: `scripts/run_collection.ps1` (Windows Task Scheduler)
  and `scripts/run_collection.sh` (cron) run `scripts/run_collection.py`. It
  takes the write lock and collects only the sources that are due according
  to the collection journal: NVD, GHSA/OSV, EUVD and KEV daily (20-hour
  minimum interval), MITRE ATLAS monthly (28 days). A failed source stays due.
  It logs to `logs/collection_*.log` and masks key values. Exit codes: 0 done
  or nothing due, 1 run failed, 3 write lock taken, 4 a source failed.
  Task commands in DEPLOYMENT.md (no task created by the project).
- Overview: alert when the last successful collection is more than 48 hours
  old, or missing (`collection_freshness` in `/v1/overview`).

### Collection fixes

- `run_collection.sh` and `.ps1` take the first Python
  that runs and imports the project's dependencies: `ASIF_PYTHON`, the
  project `.venv` (`Scripts/python.exe` or `bin/python`), `py -3`, `python3`,
  `python`; the Microsoft Store shortcut is skipped; exit code 5 with a clear
  message when none works. The log names the interpreter used.
- Planned frequencies: CIRCL daily; GitHub, ArXiv and CVE
  weekly (6 days 20 hours); every real, enabled source is now planned.
- The orchestrator's weekly "deduplication" no longer
  deletes rows (it deleted all but the latest row of each `threat_id`): it
  counts and reports them, read-only. It never ran: no weekly run in
  `logs/orchestrator.log`, and `threat_id` has been `UNIQUE` and never
  NULL in every backup since 2026-03, so it could not have deleted a row.
- NVD: each run starts 2 days before the end of the last
  one; CVE-2026-128527 (published 22:19, not yet searchable at 22:26) would
  otherwise have been skipped for good.
- EUVD: every page of each search (100 per page, the API
  maximum), up to 500 results per search (`--euvd-max-per-query`,
  `ASIF_EUVD_MAX_PER_QUERY`), with a warning when a search has more; it read
  25 only. The reload of the missing rows is not done yet (a first attempt
  was rolled back: it hid relevant rows behind duplicate links).
- Pipeline console: step 2 no longer prints the
  `threat_type` distribution (legacy field); step 3 prints the three axes of
  the new rows.
- "Données à rafraîchir" banner in orange (text 7.01:1 on
  its background, tested; red stays for KEV). Licences checked on the
  official pages on 2026-12-23: arXiv metadata CC0 1.0, MITRE ATT&CK
  licence; linked from the Méthode et sources page. NVD, CVE, EUVD, CIRCL
  and GitHub stay "à vérifier".

### Old routes and `threat_type` (step 8)

- `/threats`, `/stats` and `/sources` read the default view, like `/v1`
  (`include_*` parameters widen it; `view` in each response). `/threats`
  gains an `item_type` filter; `/stats` gains `by_item_type`;
  `/threats/{id}` says `in_default_view` and `excluded_because`.
- `threat_type` is a legacy field: kept in the responses, its filter,
  `/stats.by_threat_type` and `/threat-types` for compatibility, named in
  `legacy_fields`, and no longer charted. The Streamlit pages show the OWASP
  LLM 2025 category instead.

### Collection integrity (pending review)

- *(pending review)* Duplicate groups: an AI-relevant row is always the
  reference before a non-relevant one, then a row marked in CISA KEV, then
  the CVSS rule as before. On 2026-12-23 an EUVD reload had made
  non-relevant or unmarked EUVD rows the references of 38 relevant
  vulnerabilities (2 in KEV: GHSA-q279-jhrf-cc6v, GHSA-qrpv-q767-xqq2), which
  left the default view. The database was restored from its backup
  (`scripts/maintenance/restore_db_backup.py`; the state before the restore
  is kept in `data/threats_before_restore_20261224_005704.bak`); the new rule
  changes no link on the restored database.
- *(pending review)* A collection never stores a row it could not enrich:
  rows, enrichment, KEV marks and duplicate links are one transaction
  committed at the end; a new row whose CWE lookup failed (budget, network,
  error) is rolled back alone and its source reported failed (run
  `partial`, source due again). Rows are enriched before duplicates are
  linked.
- *(pending review)* EUVD search terms measured on every result with the
  pipeline's relevance rule: "AI agent vulnerability" (17 % relevant)
  replaced by "LLM", "agentic", "multi-agent", "MCP server" and "Model
  Context Protocol" (78 % to 99 %); 1000 results per search by default.
  The missing EUVD rows are not reloaded yet (dry run only, awaiting
  review).

### Scanner (Vague E, pending review)

- *(pending review)* Step 0: the legacy keyword-based scan is removed. It
  called an agent "safe" when a word of the threat description appeared in
  its reply. `scan_all_threats()` raises `LegacyScanRemoved`; `POST /scan`
  with `mode: "legacy"` answers 410; `testing/cli.py --mode legacy` stops
  with a message; the dashboard no longer offers it. The 5 stored legacy
  results stay in the database and `GET /scan/results/{id}` returns them as
  "historical method, not valid", without score or verdicts. Docs that said
  the mode was still reachable are corrected.
- *(pending review)* Step 1 (ranges): table `affected_ranges` (OSV ranges and
  listed versions, NVD CPE bounds, structured CNA versions; free text kept
  raw as "text"), loaded once on 2026-12-24 by
  `scripts/maintenance/reload_affected_ranges_2026_12.py` (resumable cache,
  dry run by default, a trial on 20 threats before the full pass):
  12 978 ranges. Coverage measured on the whole database: 84.3 % of the
  vulnerabilities of the default view have a structured range (GHSA, OSV,
  EUVD 100 %, NVD 74.4 %, CNVD and FSTEC 0 %).
- *(pending review)* Step 2 (advisory updates): NVD records collected by
  modification date, OSV `modified`; CVSS, CWE and status updated with a
  before/after log, reclassified when the CWE changes (never a manual
  row), rejected or withdrawn advisories marked, never deleted, and left
  out of the default view (`include_withdrawn` lifts it; new columns
  `advisory_status`, `source_modified_at`). Applied on 2026-12-24
  (`scripts/maintenance/update_advisories_2026_12.py`): 2 448 CVSS vectors
  and 99 scores that were missing, 2 non-relevant NVD rows rejected.
- *(pending review)* A rejected CVE alias of a still published GHSA: when
  the rejection names another CVE, it replaces the alias (3 advisories, two
  of them now linked duplicates of the named CVE's group); otherwise the
  advisory is marked `cve_alias_rejected` and its card says so (12). The
  default view goes from 4 112 to 4 109 rows, each CVE still shown once;
  KEV unchanged (11).
- *(pending review)* Step 3 (agent inventory): CycloneDX and SPDX JSON,
  package-lock.json, poetry.lock, requirements.txt, package.json, manual
  entry, Ollama `/api/version`; untrusted files (no XML, size and entry
  limits, nothing executed or resolved); pinned version = exact, anything
  else = "a verifier"; the model is not a component (`core/inventory.py`).

### Still to come before v2.0.0

- Documentation overhaul, version number 2.0.0, tag and release.
