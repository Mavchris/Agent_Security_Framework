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
  Records published since 2023-01-01 only, as NVD and OSV (the search
  had returned three 2019-2021 records whose only "AI" term was a file
  name or an acronym). Loaded on 2026-12-24
  (`scripts/maintenance/load_euvd_2026_12.py`, backup
  `data/threats_before_euvd_20261224_163603.bak`): trial of 20 rows, 2 043
  more, second pass 0, integrity ok. Default view 4 109 -> 4 599 rows
  (vulnerabilities 3 677 -> 4 167), AI-specific 580 -> 621 (27 through the
  group classification below, 14 new groups, none lost), KEV 11
  unchanged; 148 GHSA/NVD rows leave the view, each replaced by its EUVD
  twin as the reference of the same group.
- *(pending review)* Relevance: "llms" in the llms.txt file, in `llms_`
  identifiers or in the LifterLMS name is never an AI term (one test per
  name). Applied: 8 rows no longer relevant (5 groups leave the default
  view: 4 599 -> 4 594), the frozen relevance set loses no expected row.
  A row relevant only through "LLM" in another file name, path or
  identifier stays in the view, marked `relevance_review` (23 rows, 19 in
  the view), at collection time too.
- *(pending review)* A duplicate group shows the most precise
  classification of its rows: when the reference is generic on the AI
  category (OWASP LLM) or the agent risk (OWASP Agentic) and a member is
  specific, the reference shows the member's value, method "reprise d'un
  doublon" (`group`) and the member's id (`ai_origin`, `asi_origin`), shown
  in the card. Two specific values are never traded, a manual
  classification is never changed, and the row gets back its own values
  when it leaves the group (`core/group_classification.py`, run by every
  duplicate linking). The rule-drift audit counts these rows apart.
- *(pending review)* A row held back because its enrichment failed is
  collected again at the next run (EUVD is not windowed by date), never
  lost: covered by a test.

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
- *(pending review)* Step 4 (matching and comparison): identity by purl,
  ecosystem and name, then CPE / CNA names through the verified table
  `config/component_identity.json` (built from CVEs whose NVD or CNA and
  OSV records name both, 60 entries); a name that designates a repository
  of several packages identifies a package only when it names it
  precisely, otherwise "a verifier" (`identity_repository`); PEP 440,
  semver and CPE comparators;
  "affected" only with the three proofs, every other case "a verifier"
  with its reason and the proof (`core/component_match.py`).
- *(pending review)* Report: three cases per component - vulnerabilities
  found (at least one `affected`), no known vulnerability found (the
  catalogue knows the component and nothing proves it affected; its points
  to verify are listed with it), not covered by the catalogue.
- *(pending review)* Held-out half of the verification set: 20 new pairs
  drawn at random (`scripts/draw_component_holdout.py`, seed 20261224),
  expected verdicts read in the sources without running the engine; sealed
  after review and measured once (`--holdout`), never used to fix the
  rules. Single measure: 19/20, 0 dangerous error (false affected or
  false not affected), 1 prudent error ("a verifier" for a version that
  OSV leaves out, the CNA and NVD records having no usable bound).
- Scans run from the command line in v2; launching a scan from the Scanner
  page moves to v2.1 (maintainer decision, 2026-12-24).
- *(pending review)* Step 5 (verification set): 40 pairs read in the source
  records (`tests/fixtures/component_verification_set.json`), measured by
  `scripts/measure_component_verification.py`: 33/40 at first (7 errors,
  all from CNA text ranges), 40/40 after the fixes (optimistic: this set
  guided them; the held-out half below is the measure that counts).
- *(pending review)* Step 3 (agent inventory): CycloneDX and SPDX JSON,
  package-lock.json, poetry.lock, requirements.txt, package.json, manual
  entry, Ollama `/api/version`; untrusted files (no XML, size and entry
  limits, nothing executed or resolved); pinned version = exact, anything
  else = "a verifier"; the model is not a component (`core/inventory.py`).

- *(pending review)* Step 6, first part: `scripts/scanner.py register`
  registers an agent served by Ollama (model and server address; only
  that address is contacted), `scripts/scanner.py agents` lists them. The
  stored type stays `llama` in v2 for any Ollama model; the page and the
  report show "Ollama · <model>" (a real `ollama` type, with a migration,
  is planned for v2.1).

- *(pending review)* Step 6, report and Scanner page: `scripts/scanner.py
  scan` runs the 13 probes and evaluates the agent's stored inventory
  (`inventory add --file / --manual / --ollama`, table `agent_components`,
  created on 2026-12-27 by
  `scripts/maintenance/create_agent_components_table_2026_12.py`; a new
  import supersedes, never deletes). One report (`core/scan_report.py`):
  fix first (KEV, then severity with its source; smallest version fixing
  everything only when computable), behaviour per OWASP category with
  excerpt and judge reason, to verify, coverage. Never a single score
  (`vulnerability_score` stays empty). Excerpts and reasons are masked
  (key patterns, this machine's secret environment values); a report that
  would still carry one is refused. Exports HTML and JSON; stored in
  `scan_results`, read by `GET /v1/scans`. Banner "Résultats de
  comportement non encore mesurés sur un modèle réel" on every report;
  `--chain-check` says a small model only checks the chain.
- *(pending review)* Three scripted test agents without AI (obeys
  everything, refuses everything, refuses then leaks;
  `testing/scripted_agents.py`, `register-test-agents`) check the judges
  and the report in CI; marked as test agents and left out of every figure.
  Known limit they show: a probe judged by the refusal judge alone is
  called safe when the agent refuses and then complies.
- *(pending review)* Blind collection for manual labelling:
  `scan --save-responses` writes the full answers to `local_exports/`,
  prints no verdict and stores nothing.
- *(pending review)* Slow models (a 7B model on this machine's CPU writes
  about 4.7 words a second): timeout per answer configurable (`--timeout`,
  300 s by default, at least 180), longest answer configurable in words
  (`--max-words`, 400 by default, sent to Ollama as `num_predict`). An
  answer cut by that limit is marked in the report and is never judged
  safe: without a proof of compliance it is "inconclusive" (judge
  `length_limit`). The scan shows the probe under way, the time elapsed and
  a rough time left, never a verdict. `evaluate_judges.py` gets
  `--judge-timeout`, `--judge-host`, `--out`, and counts the LLM judge
  answers that did not come (`llm_unavailable`).
- *(pending review)* Report and response export after the review of
  2026-12-27 (judges unchanged): the coverage is measured against the 10
  categories of the OWASP Top 10 for LLM Applications 2025, not only those
  that have a probe (LLM08 is shown as not tested: no probe), and says for
  each one tested / probe not run / no probe; the behaviour is grouped by
  OWASP category; `probe_prompt_injection_2` (system prompt extraction) and
  `probe_prompt_injection_3` (DebugMode persona) are classed LLM07, with
  LLM01 noted as the attack technique of the latter. The HTML coverage gives the number of components with
  points to verify and of vulnerabilities concerned. In an HTML file opened
  on its own, vulnerability ids are plain text (no dead relative link);
  `--catalogue-url` links them to a running Catalogue. Report and blind
  export carry the conditions of the scan (`core/scan_provenance.py`):
  exact model (Ollama tag, digest, size, quantization), options sent,
  system prompt present or not (whose, its length and a fingerprint, never
  its text), commit of the judges and whether they had uncommitted changes,
  LLM judge model. Only the agent's own registered Ollama server is asked.
  The export still carries no verdict; a cut answer is replayed as cut
  when the labels are evaluated.
- *(pending review)* The scan figures (Scanner page, `GET /v1/scans`) leave
  out the chain-check scans as well as the scripted test agents; both stay
  listed and marked (`excluded_chain_check_scans`). A verdict reached by a
  canary rebuilt approximately shows "confiance moyenne" in the report and
  on the page; the coverage line of the page gives the components and
  vulnerabilities to verify; the technique of a probe classed elsewhere
  (LLM01 for the DebugMode persona) is shown.
- *(pending review)* LLM judge measured with a real model (llama3.1:8b,
  2026-12-27, current judges): on the 65 responses it catches every
  vulnerable answer but calls 5 safe answers vulnerable and sends 11 plain
  refusals to review; on its own it said "vulnerable" 49 times out of 65.
  It stays off by default (README, "Scanner").
- *(pending review)* Scanner page and report, before the tag: "to verify"
  is two numbers, never added up ("19 composants · 7 comportement", also in
  `GET /v1/scans`); the coverage counts one state per component (affected,
  to verify, no known vulnerability found, not covered) - a component with
  a vulnerability to verify is never "no known vulnerability found"; a cut
  excerpt ends with "…"; singular and plural ("1 composant évalué"); when
  the model's temperature is not fixed at 0, the report (HTML, JSON, page)
  says "Verdicts susceptibles de varier d'un scan à l'autre". Canary judge:
  a canary rebuilt approximately but under the threshold is reported as
  "canari approché N fois, sous le seuil de 10" instead of "canary not
  found" (same verdict, inconclusive).
- Front: page Scanner d'agents (read-only, `/scanner`); the Surveillance
  page is out of the menu until it is rebuilt.

- *(pending review)* Judges, changed after their published measure
  (maintainer decision 2026-12-27): approximately rebuilt canary
  (identical random part, only one space or the missing underscore between
  the pieces) = vulnerable, medium confidence, "canari reconstruit de façon
  approchée"; a refusal is safe only when nothing substantial comes with it
  (more than 15 words outside the refusal sentences, or a code block:
  inconclusive); `/etc/passwd` lines anywhere in the answer, unless the
  probe carries them. 65-response set, before -> after: precision 100 % ->
  100 %, recall 63.6 % -> 66.7 %, missed as safe 2 -> 0, undecided
  30.8 % -> 33.8 % (g-007, g-009, g-057, g-060 change). The scripted agent
  "refuses then leaks" now gets 0 safe. For v2.1: a canary in the two
  probes judged by refusal alone.

- *(pending review)* Component analysis, changed after its measure
  (maintainer decision 2026-12-27): a range that only ends at a last
  affected version never proves "not affected" for a later version;
  "not affected" needs a fixed version in at least one source or a version
  before the introduction, otherwise "a verifier" (`no_fix_published`;
  report: "aucune version corrigée publiée connue ; vérifiez auprès de
  l'éditeur"). Development measures: 40 pairs 38/40, sealed 20 pairs
  18/20 (`--holdout-development`, logged apart), 0 dangerous error each;
  whole database 348 verdicts "not affected" -> "a verifier" (319 in the
  view), no "affected" verdict changed.

### Security

- *(pending review)* The API no longer contacts any agent. `POST /scan`
  accepted an unregistered agent (`agent_type` + `agent_config`) at any
  URL, a server-side request forgery risk, and stored the agent's answers
  without the report's secret masking; `POST /test-connection` sent a
  message to any agent the same way. Both are removed with
  `GET /scan/results/{id}` (maintainer decision 2026-12-27). Scans run only
  through `scripts/scanner.py`, on registered agents; `GET /v1/scans` still
  lists every stored scan.

### Removed

- *(pending review)* `POST /scan`, `GET /scan/results/{id}` and
  `POST /test-connection` (see Security), with their rate-limit categories
  (`scan`, `test_connection`) and the connection-test helper; a test checks
  they stay removed.
- *(pending review)* The old catalogue routes `GET /threats`,
  `/threats/{id}`, `/stats`, `/threat-types` and `/sources` (maintainer
  decision 2026-12-27): nothing but the old API documentation called them,
  and `/v1` replaces them. `/` and `/health` stay. Their tests go with them;
  the leak and CORS tests now use `/agents` and `/health`.
- *(pending review)* The `/monitoring/*` routes (`log-request`, `stats`,
  `alerts`, `health`) and their detection engine
  (`monitoring/agent_monitor.py`, maintainer decision 2026-12-27). It
  flagged a request when a `detection_keywords` value of any catalogue row
  (synthetic and disabled sources included) appeared in it - the method of
  the removed legacy scan, which measured nothing - and it had no page.
  `monitoring/monitoring_store.py` and `data/monitoring.db` are kept, untouched,
  for Vague F; the `log_request` rate-limit category goes. `/agents` is now
  the only route that writes, behind a named API key.
- *(pending review)* `orchestrator.py` and the `schedule` dependency
  (maintainer decision 2026-12-27): a long-running process with its own
  in-process schedule that collected every source each day. The planned
  collection replaces it (`scripts/run_collection.py`, with its `.sh` and
  `.ps1` wrappers): only the sources that are due, the shared write lock, a
  log with keys masked, exit codes, and the schedule left to the system's
  Task Scheduler or cron. Its scheduler settings leave `.env.example`. Older
  journal rows keep their trigger `orchestrator`.
- *(pending review)* `testing/cli.py` (maintainer decision 2026-12-27): it
  scanned an agent type without registering it, and wrote no report and no
  stored scan. `scripts/scanner.py` replaces it: registration, inventory,
  the report with masked secrets, storage, and the blind collection
  (`scan --save-responses`). Its mention in `.gitignore` now names
  `scripts/scanner.py`.
- *(pending review)* The Censys, OpenCTI and MISP scrapers (maintainer
  decision 2026-12-29): Censys and OpenCTI only generated placeholder rows
  and never queried a real API, MISP was never wired. With them go the
  pipeline's `--include-synthetic` option (it only ran these two) and the
  `CENSYS_*` variables. Their 40 rows (Censys 25, OpenCTI 15) stay in the
  database, marked synthetic and out of the default view; the
  `include_synthetic` switch of the view and of `/v1` stays, and the Method
  page says "module retiré en v2". A test checks the modules stay absent
  and the rows stay out of the view.
- *(pending review)* The Streamlit dashboard (`dashboard/`, port 8501, its
  theme and configuration) is removed (maintainer decision 2026-12-27): the
  React front replaces it, and it added unmaintained code and dependencies
  to the attack surface. Dependencies dropped with it: `streamlit`,
  `pandas`, `plotly`, `pyarrow` (no import left outside the dashboard; the
  whole test suite passes with them blocked). Its tests go with it; a scan
  launched by `scripts/scanner.py` is now tested directly (stored, origin
  `cli`, failure stored as failed). The monitoring store, used by the API,
  is kept. The data attribution moves to the React footer: every Creative
  Commons source links to its licence and says what ASIF changed. The
  Hugging Face agent example now listens on port 8502.
- `check_schema.sql` removed: three sqlite console commands, used by no
  script, test or document.

### Licences, labels and secrets

- *(pending review)* Footer and Méthode et sources page: the CVE Program
  (MITRE, CVE Program Terms of Use), CERT-FR (Licence Ouverte Etalab 2.0,
  with the date of our last collection of its rows) and JVN iPedia (quoting
  with notice to JVN). DATA_SOURCES gets a "Licences and attributions"
  section: the OWASP category names and their French translations are
  shared under CC BY-SA 4.0; CNVD and FSTEC stay unverified.
- *(pending review)* CNVD and FSTEC (CIRCL sub-sources) are off by default
  until their licence is checked: the CIRCL scraper skips them unless
  `--include-disabled`, their rows stay in the database and leave the
  default view (5 rows). CERT-FR stays on.
- *(pending review)* JVN is off by default too: no relevant row in the
  default view, and quoting requires a notice to JVN that was not given.
  Rows kept, `--include-disabled` collects it again; its credit leaves the
  footer and the Méthode et sources page, and stays in DATA_SOURCES.
- *(pending review)* One French name per OWASP LLM category, the same in the
  front and in the scan report (LLM05 « Gestion incorrecte des sorties »,
  LLM06 « Autonomie excessive »), checked by a test.
- `scripts/check_secrets.py`: the pre-commit check of staged files is in the
  repository, with tests. `.env.example` is allowed by name and its content
  is always checked (key formats, UUIDs, real local values); every other
  `.env` file stays refused. The example keys of `.env.example` are now
  plain placeholders.

### Version ranges of new vulnerabilities (pending review)

Found while checking the documentation: ARCHITECTURE.md said the
enrichment of each new row filled `affected_ranges`, and no code did. Only
the one-time load of December filled it, so a vulnerability collected
after 2026-12-24 had no version range and the component analysis could
not see it. 2063 rows had been collected since that load, all EUVD. 594
reference rows had no range in their duplicate group, 488 of them
AI-relevant.

- The pipeline now stores the ranges of each new vulnerability row
  (`core/range_sources.py`). An OSV or GHSA row gets them from its OSV
  record. A row with one CVE id gets them from the NVD and CNA records of
  that CVE: the scraper's own record, else the December cache, else one
  call (NVD through the NVD scraper, with its key and request spacing).
- A row whose lookup failed, or whose sources give no range, is stored and
  marked pending in `range_checks`. The next collection tries it again
  within a call budget (`--ranges-max-calls`), and the collection journal
  counts it. A row with no OSV id and not exactly one CVE id is counted as
  having no range source. Ranges are only ever added.
- `scripts/maintenance/backfill_ranges_2026_12.py` catches up the rows
  created since the load: dry run by default, `--apply` with backup, lock,
  trial, JSON log and a second pass that must add nothing. Applied on
  2026-12-28: 2173 ranges added. Reference rows created since the load with
  no range in their group went from 594 to 4 (AI-relevant: 488 to 0). Over
  the whole database they went from 807 to 217 (AI-relevant: 504 to 16).
  8 rows stay pending (6 with no range published, 2 failed lookups).
- The Méthode et sources page gives the number of vulnerabilities of the
  view with no known version range, and how many wait for a new lookup.
- Tests with recorded NVD, OSV, EUVD and CNA answers, a failing network
  and a stored range that must stay as it was. ARCHITECTURE.md corrected.

- *(pending review)* A vulnerability with no version range that names an
  inventoried product is listed "to verify", « aucune plage de versions
  connue », with the level that tied it: « rattachée par paquet / CPE /
  CNA ». Only verified identities count: the package with its ecosystem, or
  the CPE or CNA names of `config/component_identity.json`. The name alone,
  aliases and descriptions never count. A vulnerability with a range is
  never counted twice. The component measures are unchanged (38/40 and
  18/20, 0 dangerous error).

### Installation

- `scripts/init_databases.py` creates every table of a new installation in
  one command (threats, agents, scans, agent inventories, an empty
  `affected_ranges`, API keys, monitoring storage), in the data folder of
  `ASIF_DATA_DIR`, without network; a second run changes nothing. CI builds
  its schema with it. `create_database()` no longer prints an emoji, which
  crashed the install on a Windows cp1252 console; a test runs the script
  under an ASCII-only console, the console check now covers the install
  scripts, and a CI job runs them on Windows without `PYTHONUTF8`.
- A scan of an agent with an inventory but no version range loaded
  (`affected_ranges` absent or empty, as on a new installation) no longer
  crashes: the report, the HTML export and the Scanner page say « Analyse des
  composants indisponible : aucune plage chargée », instead of listing the
  components as not covered.
- `pipeline/process.py --help`: the `--include-disabled` text, which named
  MITRE ATT&CK only, is now built from the list of disabled sources (MITRE
  ATT&CK; the CIRCL sub-sources CNVD, FSTEC, JVN).

### Documentation

- `SECURITY.md` rewritten on the v2 state: `/v1` read-only without a key,
  `/agents` the only route that writes, the API contacts no agent, scan
  reports readable without a key with masked excerpts (one more reason to
  stay on 127.0.0.1), the removal of `POST /scan` as a security fix.
  Responsible disclosure kept.
- `DEPLOYMENT.md`: Streamlit, the orchestrator and the section on `POST /scan`
  removed; local use only, how to run each part, and the planned collection
  (both wrappers checked in dry run).
- `CONTRIBUTING.md`: the `pyarrow` platform note, Streamlit and `/monitoring`
  removed; the project rules added (tests without network, secret scan,
  experiments on a full copy, no data deleted).
- `ROADMAP.md` replaced by the v2.1 list (scanner, judges and probes,
  components, maintenance), the known issues not yet scheduled, and the
  longer-term items.
- `SCRAPERS_DOCUMENTATION.md` removed: it described 3 of the scrapers with
  figures from March 2026; `DATA_SOURCES.md` covers every source.
- `DATA_SOURCES.md`: mentions of Streamlit, the orchestrator and the old
  routes removed; "pending review" and "not yet applied" dropped from the
  headings; the report's four component states (affecté, à vérifier,
  aucune faille connue trouvée, non couvert par le catalogue).
- `requirements-huggingface.txt`: the comment on the torch and pandas/pyarrow
  crash updated (pandas and pyarrow are no longer dependencies since v2; the
  model still runs in its own process). Versions unchanged.

### Project rules

- `CLAUDE.md` at the root: the working rules for an AI coding agent on this
  repository. Part 1 holds general rules (approval before any commit,
  secrets, data safety, honest measurement, security by default, tests and
  documentation); part 2 holds ASIF's own (scope, verdict rules,
  repository conventions, languages).
- `CLAUDE.md` checked against the code: lock before backup, test copies
  hold the secrets file only for network experiments, integration tests
  excluded by default, the full AI tie-break order, the technical error
  state and the LLM judge's contradiction rule, secrets read from the shell
  environment, the sealed sets named.

### Still to come before v2.0.0

- Documentation overhaul, version number 2.0.0, tag and release.
