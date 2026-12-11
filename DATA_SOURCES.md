# CTI Data Sources

## Active (wired into `pipeline/process.py`, 8 sources)

All sources below make real network calls with no authentication required, except where noted.

| Source | Scraper | What it collects |
|--------|---------|-------------------|
| CVE | `scrapers/cve_scraper.py` | CVEs for AI/LLM vendors and products, via the CIRCL cve-search public API (`cve.circl.lu`) |
| NVD | `scrapers/nvd_scraper.py` | AI-related CVEs from the NIST NVD API 2.0: one `keywordSearch` per AI term (`keywordExactMatch` for phrases), `pubStartDate`/`pubEndDate` window since the last collection (stored in `data/nvd_state.json`; NVD rejects windows over 120 days, so longer spans are split), pagination, optional `NVD_API_KEY` (environment variable or `config/.env.local`, never in the code; header `apiKey`), 6 s between requests without a key / 0.6 s with one (NVD limits: 5 / 50 requests per rolling 30 s). Without a saved state the first run covers the last 120 days; `python pipeline/process.py --only NVD --nvd-since 2023-01-01` collects only NVD from an explicit date (backfill). Before 2026-12 the request had no filter at all and returned the same 200 oldest CVEs (CVE-1999-*) every run; those 98+2 rows stay in the database, not AI-relevant |
| GitHub Security | `scrapers/github_scraper.py` | Public security advisories / exploit PoCs |
| ArXiv | `scrapers/arxiv_scraper.py` | Research papers on AI/agent security, via the official ArXiv API |
| MITRE ATT&CK | `scrapers/mitre_scraper.py` | Adversarial techniques |
| OpenCTI | `scrapers/opencti_scraper.py` | **Synthetic placeholder feeds** - not real intelligence. Only runs with `python pipeline/process.py --include-synthetic`; rows carry `is_synthetic = 1` |
| **CIRCL Vulnerability-Lookup** | `scrapers/circl_vulnerability_lookup_scraper.py` | Recent vulnerabilities from **CNVD (China), FSTEC/BDU (Russia), JVN (Japan) and CERT-FR (France)**, via CIRCL's public aggregator (`vulnerability.circl.lu`). Extends coverage beyond the mostly Anglo-American sources above; entries are kept in their original language (Chinese/Russian/French) as the source of truth, with an optional machine translation to English alongside them (see [Translation of non-English sources](#translation-of-non-english-sources) below) — except JVN, which JVN itself already publishes in English. |
| **EUVD** | `scrapers/euvd_scraper.py` | The EU Vulnerability Database, operated by ENISA (EU cybersecurity agency) under the NIS2 directive (`euvdservices.enisa.europa.eu`) |

## Not currently active

- **MISP** (`scrapers/misp_scraper.py`) — the scraper file exists but is not imported or called by `pipeline/process.py`. No MISP data is currently in `data/threats.db`.
- **Censys** (`scrapers/censys_scraper.py`) — the method the pipeline calls (`fetch_exposures`) generates synthetic placeholder entries and never contacts the real Censys API. It only runs with `--include-synthetic`, and its rows carry `is_synthetic = 1`. A second method, `fetch_real_censys_data`, does call the real API but isn't wired into the pipeline, and the credentials currently in `config/.env.local` return `401 Unauthorized` when tested directly against it.

## Severity: what each value actually is

`severity` is always on the scale critical / high / medium / low / unknown, but it doesn't mean the same thing for every source. `severity_source` says how it was produced (`core/data_quality.py`):

| `severity_source` | Meaning | Sources |
|---|---|---|
| `cvss` | Derived from a CVSS rating; `cvss_score` holds the score when the source gives one (standard thresholds: 9.0 critical, 7.0 high, 4.0 medium, 0.1 low) | CVE, NVD, EUVD, JVN |
| `vendor` | The publisher's own rating scale - a real measurement, but not CVSS | CNVD, FSTEC |
| `estimated` | A heuristic unrelated to impact - **not a measurement** | GitHub (stars), MITRE ATT&CK (number of platforms) |
| `default` | The same value for every record - **not a measurement** | ArXiv (`medium`) |
| `manual` | Hand-set value of a synthetic source | Censys, OpenCTI, MISP, the 2026-03 seed rows |
| `unknown` | No rating available | CERT-FR (always), records without CVSS |

Measured at the 2026-12-10 audit (`scripts/maintenance/audit_data_quality.py`), 871 rows: measured (cvss + vendor) 37.7%, estimated 25.7%, unknown 18.8%, default 13.2%, manual 4.6%. Filtering or charting "critical" threats without looking at `severity_source` mixes measurements with popularity scores.

## Publication dates

`collected_at` is when the scraper fetched a record and `created_at` when it was inserted - neither is the threat's publication date. Since 2026-12, `published_at` stores the publication date the scrapers already produced (CVE, NVD, EUVD, ArXiv, CIRCL sources) and `published_precision` says how exact it is: `day`, or `month` for older ArXiv rows whose month was read from the arXiv identifier (YYMM). Rows collected before that, without a certain match in the raw dumps, keep `published_at = NULL`. GitHub, MITRE and the synthetic sources have no publication date.

## AI relevance (`ai_relevant`, `relevance_reason`)

Scope: a threat is relevant when **its target is an AI system or a product that really embeds a model** - whatever the kind of flaw. AI used as a tool (an LLM wrote the patch, found the bug, reviewed the code) or as the attacker's weapon does not count. Rule (`core/relevance.py`, since 2026-12):

1. Sentences that only mention AI as a development tool ("fix generated by an LLM", "LLM assistance was used", "found by an AI tool", "Assisted-by:") and credit lines ("reported by X at Anthropic") are ignored.
2. An explicit AI term is required in the rest of the text (title, description, translations), always on word boundaries - "LLM" never matches LifterLMS or LLMNR, and ambiguous words ("jailbreak", "Gemini") need AI context. **Weak terms** (`core.relevance.WEAK_TERMS`, currently only "chatbot") also name non-AI things - a scripted chat widget has no model - so alone they need a second AI signal (a strong term, another weak term, or the trusted source); strong combinations such as "AI chatbot" or "LLM chatbot" count on their own. The word **"AI" in capitals, standing alone** (case-sensitive: "Ai", "OPENAI", "AI2" don't match) is accepted as that second signal - never on its own, which would let any marketing label in. Rows rejected for a weak term alone keep `ai_relevant = 0` with `relevance_reason = 'weak_term_only:<term>'`, so they can be queried and arbitrated later (e.g. by the LLM classification). Other candidate weak terms - `mcp`, `rag`, `copilot`, `claude`, `agentic` - were evaluated on 2026-12-11 and left strong: each was the only AI term for very few relevant rows (5, 1, 8, 2 and 3), almost all genuine AI systems (7 of the 8 Copilot rows come from the trusted CVE source anyway).
3. The only source signal accepted is the CVE source, which is queried by AI vendor/product. A category match from the classifier no longer counts (its keywords - "prompt", "override", "checkpoint", "drift" - are generic), and keyword-based sources (NVD, EUVD, GitHub, ArXiv) are re-checked on the text: NVD's `keywordSearch` matches substrings ("OpenAI" in "OpenAirInterface") and found 37 Linux kernel CVEs only through an LLM-assisted patch note.

Descriptions are stored up to 4000 characters (`core.data_quality.MAX_DESCRIPTION_CHARS`; 1000, or 500 for GitHub/MITRE, before 2026-12). The old limit cut off the very sentence that made long NVD records match ("... LLM assistance was used"); the 54 NVD rows whose search keyword had been cut off were reloaded in full (`scripts/maintenance/refresh_truncated_descriptions_2026_12.py`). Rows collected earlier may still be truncated (164 other NVD rows, 86 ArXiv, 50 MITRE, 11 EUVD, 3 JVN, 1 CVE at the time of writing).

Off-topic threats stay in the database with `ai_relevant = 0` (quarantine) - never deleted. `relevance_reason` says why each row is or isn't relevant.

**Measured** on 60 real threats labelled by hand (`tests/fixtures/golden_threats.json`, proposed by Claude, reviewed and corrected by the maintainer; `python scripts/maintenance/evaluate_relevance.py`): previous rule precision 70.6% / recall 80.0%, current rule precision 81.1% / recall 100%. **These are development figures**: the rule was written while looking at this same set, so they are optimistic; a second, unseen labelled set is needed for an honest estimate. The 7 remaining false positives need to understand the *role* of AI in the text (AI as the attacker's weapon, AI as an analysis tool, AI without a security dimension), which a term list cannot do.

## Duplicates: linked by canonical CVE/GHSA id, never by title

Rows are never merged or deleted. `canonical_id` holds the record's main public id - a CVE from the `threat_id` itself, a title starting with a CVE id, exactly one CVE among the record's aliases (EUVD publishes CVE/GHSA aliases, now stored in `cve_aliases`), otherwise a GHSA id. Descriptions are not searched (they often cite other, related CVEs), and titles are never compared: the audit found e.g. 12 FSTEC entries with the same generic title for 12 distinct vulnerabilities. Rows sharing a `canonical_id` point to one reference row through `duplicate_of` (reference: a row with a CVSS score first, then a CVSS-derived severity, then a vendor rating, then the oldest). Synthetic rows get no `canonical_id` and are never linked.

Live per-source counts are available via the `/stats` API endpoint or the Catalog dashboard rather than hardcoded here, since they change every time the pipeline runs.

## Translation of non-English sources

CNVD (Chinese), FSTEC/BDU (Russian) and CERT-FR (French) entries can optionally be machine-translated to English via [Argos Translate](https://github.com/argosopentech/argos-translate) (`core/translation.py`) — fully offline, no API key or per-call cost, using models downloaded once. This is **optional and off by default**: it's not in `requirements.txt` (see `requirements-translation.txt` and [INSTALLATION.md](INSTALLATION.md#optional-translation-of-non-english-sources)). Without it, non-English entries are stored exactly as before this feature existed — original text only, no translated columns populated.

The original-language `title`/`description` always remain the source of truth; the translation is stored alongside in `title_translated`/`description_translated` and is purely a reading aid — a real analyst decision should never rest on the machine translation alone.

**Quality is uneven and this matters for how the translation should be used**, based on real samples checked before this went into the pipeline (Vague 3a diagnostic):

- **Russian (FSTEC) and French (CERT-FR): good.** Fluent, technically accurate on the samples checked — usable for triage without going back to the original.
- **Chinese (CNVD): description only, not title.** Short CNVD titles lost security-critical detail in testing — e.g. "buffer overflow" disappearing entirely, filenames getting truncated mid-string. Descriptions stayed usable (translated but a bit clunky) even where titles didn't, so **CNVD titles are deliberately never translated** (`core/translation.py:FIELDS_TO_TRANSLATE`) rather than shipping a translation that silently drops the one detail that mattered. Treat a translated CNVD description as a rough pointer to go check the original, not a citable summary.

None of this is a substitute for the original text, and none of it should be cited as if it were an official translation — it's a triage/comprehension aid for readers who don't read the source language.
