"""
Complete ETL Pipeline: Scrape → Classify → Store
Enhanced with MITRE ATT&CK, Shodan, and OpenCTI sources
"""

import json
import sqlite3
from datetime import datetime
import sys
import os

# Force UTF-8 output: on Windows, sys.stdout/stderr default to the system
# codepage (cp1252), which cannot encode the emoji used throughout this
# pipeline's console messages. Only reconfigure when run directly
# (python pipeline/process.py) - when imported by another entry point
# (scripts/run_collection.py), that one owns the process-wide streams.
if __name__ == "__main__":
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scrapers.cve_scraper import CVEScraper
from scrapers.github_scraper import GitHubScraper
from scrapers.arxiv_scraper import ArxivScraper
from scrapers.mitre_scraper import MitreAttackScraper
from scrapers.censys_scraper import CensysScraper
from scrapers.opencti_scraper import OpenCTIScraper
from scrapers.nvd_scraper import NVDScraper
from scrapers.circl_vulnerability_lookup_scraper import CIRCLVulnerabilityLookupScraper
from scrapers.circl_vulnerability_lookup_scraper import DB_SOURCE as CIRCL_DB_SOURCE
from scrapers.euvd_scraper import EUVDScraper
from scrapers.atlas_scraper import AtlasScraper
from scrapers.kev_scraper import KEVScraper
from scrapers.osv_scraper import OSVScraper
from core.kev import enrich_kev
from core.classifier import ImprovedThreatClassifier
from core.relevance import assess_relevance, flag_identifier_only
from core.data_quality import (
    MAX_DESCRIPTION_CHARS, SYNTHETIC_SOURCES, canonical_id, ensure_columns, link_duplicates,
    coherent_severity, normalize_severity, parse_aliases, parse_cvss_score, published_with_precision, item_type_for,
    DISABLED_SOURCES,
    arxiv_published_month,
)
from core.translation import translate_threat_fields
from core.paths import THREATS_DB


DEFAULT_DB_PATH = THREATS_DB


def create_database(db_path=DEFAULT_DB_PATH):
    """Create database tables if they don't exist"""

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # Create threats table with extended fields
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS threats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        threat_id TEXT UNIQUE,
        title TEXT,
        description TEXT,
        test_payload TEXT,
        detection_keywords TEXT,
        threat_type TEXT,
        severity TEXT,
        source TEXT,
        url TEXT,
        collected_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        ai_relevant BOOLEAN DEFAULT 0
    )
    ''')

    # Migration: add ai_relevant to a pre-existing database that predates
    # this column. Default 0 is just a placeholder - the full reclassify
    # pass overwrites it for every row, this only covers new inserts that
    # might land before a full reclassification is run.
    try:
        cursor.execute('ALTER TABLE threats ADD COLUMN ai_relevant BOOLEAN DEFAULT 0')
    except sqlite3.OperationalError:
        pass  # column already exists

    # Migration: translation columns (Vague 3a - core/translation.py).
    # source_language is set by the scraper for known non-English sources
    # (CNVD=zh, FSTEC=ru, CERT-FR=fr); title_translated/description_translated
    # stay NULL per-field when translation wasn't attempted for that field
    # (e.g. zh titles - see core/translation.py FIELDS_TO_TRANSLATE) or
    # wasn't available/failed. translated_at lets a future engine change
    # identify which rows predate it and need retranslation.
    for column, coltype in [
        ('source_language', 'TEXT'),
        ('title_translated', 'TEXT'),
        ('description_translated', 'TEXT'),
        ('translated_at', 'TIMESTAMP'),
    ]:
        try:
            cursor.execute(f'ALTER TABLE threats ADD COLUMN {column} {coltype}')
        except sqlite3.OperationalError:
            pass  # column already exists

    # Migration: data-quality columns (Vague D1 part 2 - core/data_quality.py):
    # cvss_score, severity_source, published_at/published_precision,
    # canonical_id, cve_aliases, duplicate_of, is_synthetic.
    ensure_columns(conn)

    # Version ranges and the state of their lookup (core.range_sources): the
    # pipeline stores the ranges of each new vulnerability row.
    from core.range_sources import ensure_tables as _ensure_range_tables
    _ensure_range_tables(conn)
    # Journal of the collection runs (core.collection_log), read by the API.
    from core.collection_log import ensure_table as _ensure_collection_runs
    _ensure_collection_runs(conn)

    conn.commit()
    conn.close()
    # ASCII only: create_database() is also called by other entry points
    # (scripts/init_databases.py), which do not reconfigure the console.
    print("Database tables created/verified")


def _nvd_publication_dates(db_path):
    """{CVE id: NVD publication date} from the database - the real date of
    PYSEC/GO records that OSV republished later (scrapers/osv_scraper.py)."""
    conn = sqlite3.connect(db_path)
    try:
        return dict(conn.execute(
            "SELECT canonical_id, MIN(published_at) FROM threats WHERE source = 'NVD' "
            "AND canonical_id LIKE 'CVE-%' AND published_at IS NOT NULL GROUP BY canonical_id"))
    except sqlite3.OperationalError:   # brand-new database without the column yet
        return {}
    finally:
        conn.close()


def include_disabled_help() -> str:
    """The --include-disabled help, built from DISABLED_SOURCES so it cannot go stale."""
    circl = set(CIRCL_DB_SOURCE.values())
    own = [s for s in DISABLED_SOURCES if s not in circl]
    sub = [s for s in DISABLED_SOURCES if s in circl]
    parts = [", ".join(own)] if own else []
    if sub:
        parts.append(f"the CIRCL sub-sources {', '.join(sub)}")
    return ("also run the sources disabled by default: " + "; ".join(parts) +
            " (reasons in core/data_quality.DISABLED_SOURCES; their rows stay in the database either way)")


class _SkippedSource(Exception):
    """Raised inside a source's block when it isn't selected (only=...)."""


class _SkippedSyntheticSource(_SkippedSource):
    """Raised inside a synthetic source's block when it isn't requested."""


class _SkippedDisabledSource(_SkippedSource):
    """Raised inside a disabled source's block (core.data_quality.DISABLED_SOURCES)."""


PIPELINE_SOURCES = ("CVE", "GitHub", "ArXiv", "MITRE ATT&CK", "Censys", "NVD",
                    "OpenCTI", "CIRCL", "EUVD", "ATLAS", "KEV", "OSV")

# Sources whose records are revised in place by the publisher (ATLAS
# publishes a new monthly release of the same techniques): an existing row
# with the same threat_id is updated instead of skipped. created_at,
# canonical_id/duplicate_of and translations are kept.
UPSERT_SOURCES = ("MITRE ATLAS",)
_UPSERT_COLUMNS = ("title", "description", "test_payload", "detection_keywords", "threat_type",
                   "severity", "url", "collected_at", "ai_relevant", "severity_source",
                   "cvss_score", "published_at", "published_precision", "relevance_reason",
                   "item_type")


def _extend(all_threats, rows, pipeline_source):
    """Add a source's rows, each tagged with the pipeline source that
    collected it (a row's own 'source' can differ: OSV gives GHSA rows,
    CIRCL gives CNVD, FSTEC...)."""
    for r in rows:
        r[PIPELINE_SOURCE_KEY] = pipeline_source
    all_threats.extend(rows)


PIPELINE_SOURCE_KEY = "_pipeline_source"


def store_ranges(conn, sources, threat_id, threat, fresh=False):
    """Version ranges of one stored row (core.range_sources), in their own
    savepoint: an error leaves the row stored, marked pending. -> entry or
    None (not a real vulnerability)."""
    from core import range_sources as RS
    previous = conn.row_factory
    conn.row_factory = sqlite3.Row
    try:
        found = conn.execute("SELECT * FROM threats WHERE threat_id = ?", (threat_id,)).fetchone()
    finally:
        conn.row_factory = previous
    row = dict(found) if found else None
    if row is None or not RS.is_real_vulnerability(row):
        return None
    conn.execute("SAVEPOINT store_ranges")
    try:
        entry = RS.check_row(conn, sources, row, threat, fresh=fresh)
    except Exception as e:  # noqa: BLE001 - this row only, tried again next run
        conn.execute("ROLLBACK TO store_ranges")
        entry = {"threat_id": threat_id, "status": "pending", "ranges": 0,
                 "reason": f"error while storing ranges: {type(e).__name__}"}
        RS.record_check(conn, threat_id, "pending", entry["reason"], 0, RS._now())
    conn.execute("RELEASE store_ranges")
    return entry


def enrich_new_rows(conn, new_ids, cpes_by_threat, db_path, max_calls=100, get=None):
    """CWE, product and two-axis classification of the rows this run
    inserted (core.enrichment); cache next to the database, JSON log in
    the log folder. Commits."""
    from core.enrichment import enrich_rows
    lookups = make_lookups(db_path, max_calls, get)
    report = enrich_rows(conn, new_ids, lookups, cpes_by_threat)
    conn.commit()
    lookups.save()
    report["log"] = write_enrichment_log(report)
    return report


def make_lookups(db_path, max_calls=100, get=None):
    """NVD / CVE Services lookups, cache next to the database."""
    from core.enrichment import Lookups
    return Lookups(get=get, api_key=os.environ.get("NVD_API_KEY"), max_calls=max_calls,
                   cache_path=os.path.join(os.path.dirname(os.path.abspath(db_path)), "enrichment_cache.json"))


def write_enrichment_log(report) -> str:
    from core.paths import LOG_DIR
    os.makedirs(LOG_DIR, exist_ok=True)
    log = os.path.join(LOG_DIR, f"enrich_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.json")
    with open(log, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    return log


AXES = (("weakness_class", "Weakness class (CWE)"), ("ai_category", "OWASP LLM 2025"),
        ("asi_category", "OWASP Agentic 2026"))


def axes_summary(conn, threat_ids) -> dict:
    """Distribution of the three axes over these rows (the new rows of a run):
    {column: [(value, count), ...] most frequent first}; NULL is 'unclassified'."""
    out = {}
    ids = list(threat_ids)
    for col, _ in AXES:
        counts = {}
        for i in range(0, len(ids), 500):
            chunk = ids[i:i + 500]
            marks = ",".join("?" * len(chunk))
            for value, n in conn.execute(f"SELECT COALESCE({col}, 'unclassified'), COUNT(*) FROM threats "
                                         f"WHERE threat_id IN ({marks}) GROUP BY 1", chunk):
                counts[value] = counts.get(value, 0) + n
        out[col] = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return out


def print_axes_summary(summary, top=6):
    for col, title in AXES:
        rows = summary.get(col) or []
        total = sum(n for _, n in rows)
        print(f"   {title}, new rows ({total}):")
        for value, n in rows[:top]:
            print(f"      - {value:<25} : {n:4d} ({n / total * 100:5.1f}%)")
        if len(rows) > top:
            rest = sum(n for _, n in rows[top:])
            print(f"      - {f'{len(rows) - top} other values':<25} : {rest:4d} ({rest / total * 100:5.1f}%)")


def run_pipeline(include_synthetic=False, only=None, nvd_since=None, nvd_max_results=2000,
                 db_path=DEFAULT_DB_PATH, test_limit=None, include_disabled=False,
                 enrich=True, enrich_max_calls=100, enrich_get=None, trigger="manual",
                 euvd_max_per_query=None, ranges=True, ranges_max_calls=300, ranges_sources=None):
    """Takes the shared database write lock (core.write_lock) for the whole
    run - collection included - then runs _run_pipeline. If another process
    holds it, raises WriteLockBusy before anything is collected or written.
    Each run is recorded in the collection_runs table (core.collection_log):
    running, then success / partial (a source failed) / failed; trigger
    "manual" or "scheduled" (scripts/run_collection.py).
    enrich: CWE, product and classification of the new rows
    (core.enrichment), at most enrich_max_calls live network calls.
    ranges: version ranges of the new vulnerability rows, then a new try
    for the rows still pending (core.range_sources), at most
    ranges_max_calls live calls; ranges_sources: a RangeSources (tests)."""
    from core.collection_log import finish_run, start_run
    from core.write_lock import write_lock
    with write_lock("pipeline", db_path):
        create_database(db_path)
        run_id = start_run(db_path, trigger=trigger,
                           options={"only": only, "include_synthetic": include_synthetic,
                                    "include_disabled": include_disabled, "test_limit": test_limit,
                                    "euvd_max_per_query": euvd_max_per_query})
        try:
            result = _run_pipeline(include_synthetic=include_synthetic, only=only, nvd_since=nvd_since,
                                   nvd_max_results=nvd_max_results, db_path=db_path, test_limit=test_limit,
                                   include_disabled=include_disabled, enrich=enrich,
                                   enrich_max_calls=enrich_max_calls, enrich_get=enrich_get,
                                   euvd_max_per_query=euvd_max_per_query, ranges=ranges,
                                   ranges_max_calls=ranges_max_calls, ranges_sources=ranges_sources)
        except BaseException as e:
            finish_run(db_path, run_id, "failed", error=type(e).__name__)
            raise
        finish_run(db_path, run_id, "partial" if result["failed_sources"] else "success",
                   result["source_counts"], result["failed_sources"], result["inserted"], result["updated"],
                   ranges=result.get("ranges"))
        return result


def _run_pipeline(include_synthetic=False, only=None, nvd_since=None, nvd_max_results=2000,
                  euvd_max_per_query=None,
                  db_path=DEFAULT_DB_PATH, test_limit=None, include_disabled=False,
                  enrich=True, enrich_max_calls=100, enrich_get=None, ranges=True, ranges_max_calls=300,
                  ranges_sources=None):
    """
    Complete ETL pipeline:
    1. Scrape from the real sources (plus the synthetic ones - Censys,
       OpenCTI - only when include_synthetic=True: their data is
       placeholder and must never be presented as real threats)
    2. Classify each threat
    3. Store in database (with severity provenance, CVSS score,
       publication date, CVE/GHSA aliases, canonical id, is_synthetic),
       then link duplicates by canonical id (no deletion)

    only: restrict collection to these source names (PIPELINE_SOURCES),
    e.g. ["NVD"]; classification and storage are unchanged.
    nvd_since: datetime - NVD collection starts there instead of at its
    saved state (first run / backfill); see scrapers/nvd_scraper.py.
    nvd_max_results: cap on NVD CVEs per run; if reached, the NVD state is
    not advanced (the period is fetched again next time).
    db_path: database to write (a copy for test collections).
    include_disabled: also run the disabled sources (DISABLED_SOURCES,
    e.g. MITRE ATT&CK) - off by default, even when named in only.
    test_limit: keep at most N records from each new source (ATLAS: N
    techniques + N case studies; KEV: N catalog entries; OSV: N advisories
    per package) - a limited test collection before the full one.
    KEV is an enrichment: its entries are not stored as rows, they mark
    existing rows (core/kev.py) after storage.
    """
    if only:
        unknown = [o for o in only if o not in PIPELINE_SOURCES]
        if unknown:
            raise ValueError(f"Unknown sources {unknown}; available: {PIPELINE_SOURCES}")
    
    print("=" * 70)
    print("🚀 STARTING AGENT SECURITY INTELLIGENCE PIPELINE (ENHANCED)")
    print("=" * 70)
    
    # Create database
    create_database(db_path)
    
    # STEP 1: SCRAPE FROM ALL SOURCES
    print("\n[STEP 1/3] SCRAPING FROM ALL SOURCES (9 SOURCES)...")
    print("-" * 70)
    
    all_threats = []
    source_counts = {}
    failed_sources = []   # sources whose collection raised (journal: core.collection_log)
    
    # CVE Scraper
    print("\n🔍 CVE Scraper...")
    try:
        if only and 'CVE' not in only:
            raise _SkippedSource()
        cve_scraper = CVEScraper()
        cve_threats = cve_scraper.fetch_cves(max_results=100)
        cve_scraper.save_to_json()
        _extend(all_threats, cve_threats, 'CVE')
        source_counts['CVE'] = len(cve_threats)
        print(f"   ✅ Collected {len(cve_threats)} CVE threats")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['CVE'] = 0
        failed_sources.append('CVE')
    
    # GitHub Scraper
    print("\n🔍 GitHub Scraper...")
    try:
        if only and 'GitHub' not in only:
            raise _SkippedSource()
        github_scraper = GitHubScraper()
        github_threats = github_scraper.fetch_exploits(max_per_query=25)
        github_scraper.save_to_json()
        _extend(all_threats, github_threats, 'GitHub')
        source_counts['GitHub'] = len(github_threats)
        print(f"   ✅ Collected {len(github_threats)} GitHub threats")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['GitHub'] = 0
        failed_sources.append('GitHub')
    
    # ArXiv Scraper
    print("\n📚 ArXiv Scraper...")
    try:
        if only and 'ArXiv' not in only:
            raise _SkippedSource()
        arxiv_scraper = ArxivScraper()
        arxiv_threats = arxiv_scraper.fetch_papers(max_per_query=20)
        arxiv_scraper.save_to_json()
        _extend(all_threats, arxiv_threats, 'ArXiv')
        source_counts['ArXiv'] = len(arxiv_threats)
        print(f"   ✅ Collected {len(arxiv_threats)} ArXiv threats")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['ArXiv'] = 0
        failed_sources.append('ArXiv')
    
    # MITRE ATT&CK Scraper
    print("\n🎯 MITRE ATT&CK Scraper...")
    try:
        if only and 'MITRE ATT&CK' not in only:
            raise _SkippedSource()
        if 'MITRE ATT&CK' in DISABLED_SOURCES and not include_disabled:
            raise _SkippedDisabledSource()
        mitre_scraper = MitreAttackScraper()
        mitre_threats = mitre_scraper.fetch_techniques(max_results=50)
        mitre_scraper.save_to_json()
        _extend(all_threats, mitre_threats, 'MITRE ATT&CK')
        source_counts['MITRE ATT&CK'] = len(mitre_threats)
        print(f"   ✅ Collected {len(mitre_threats)} MITRE ATT&CK techniques")
    except _SkippedDisabledSource:
        print(f"   ⏭️ Disabled: {DISABLED_SOURCES['MITRE ATT&CK']} "
              f"(rows kept, marked source_disabled; --include-disabled to run it)")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['MITRE ATT&CK'] = 0
        failed_sources.append('MITRE ATT&CK')
    
    # Censys Scraper
    print("\n🔍 Censys Scraper...")
    try:
        if only and 'Censys' not in only:
            raise _SkippedSource()
        if not include_synthetic:
            raise _SkippedSyntheticSource()
        censys_scraper = CensysScraper()
        censys_threats = censys_scraper.fetch_exposures(max_per_query=10)
        censys_scraper.save_to_json()
        _extend(all_threats, censys_threats, 'Censys')
        source_counts['Censys'] = len(censys_threats)
        print(f"   ✅ Collected {len(censys_threats)} Censys exposures")
    except _SkippedSyntheticSource:
        print("   ⏭️ Skipped: synthetic source (run with --include-synthetic to collect it)")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['Censys'] = 0
        failed_sources.append('Censys')
    
    # NVD Scraper
    print("\n🛡️ NVD Scraper...")
    try:
        if only and 'NVD' not in only:
            raise _SkippedSource()
        nvd_scraper = NVDScraper()
        nvd_threats = nvd_scraper.fetch_cves(max_results=nvd_max_results, since=nvd_since)
        nvd_scraper.save_to_json()
        _extend(all_threats, nvd_threats, 'NVD')
        source_counts['NVD'] = len(nvd_threats)
        print(f"   ✅ Collected {len(nvd_threats)} NVD threats")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['NVD'] = 0
        failed_sources.append('NVD')

    # OpenCTI Scraper
    print("\n🌐 OpenCTI Scraper...")
    try:
        if only and 'OpenCTI' not in only:
            raise _SkippedSource()
        if not include_synthetic:
            raise _SkippedSyntheticSource()
        opencti_scraper = OpenCTIScraper()
        opencti_threats = opencti_scraper.fetch_threats(max_results=50)
        opencti_scraper.save_to_json()
        _extend(all_threats, opencti_threats, 'OpenCTI')
        source_counts['OpenCTI'] = len(opencti_threats)
        print(f"   ✅ Collected {len(opencti_threats)} OpenCTI threats")
    except _SkippedSyntheticSource:
        print("   ⏭️ Skipped: synthetic source (run with --include-synthetic to collect it)")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['OpenCTI'] = 0
        failed_sources.append('OpenCTI')

    # CIRCL Vulnerability-Lookup Scraper (CNVD/FSTEC/JVN/CERT-FR)
    print("\n🌍 CIRCL Vulnerability-Lookup Scraper...")
    try:
        if only and 'CIRCL' not in only:
            raise _SkippedSource()
        # Sub-sources whose licence is not verified are off by default (DISABLED_SOURCES).
        circl_off = [k for k, s in CIRCL_DB_SOURCE.items() if s in DISABLED_SOURCES and not include_disabled]
        for k in circl_off:
            print(f"   Disabled: {CIRCL_DB_SOURCE[k]} - {DISABLED_SOURCES[CIRCL_DB_SOURCE[k]]} "
                  f"(rows kept; --include-disabled to collect it)")
        circl_scraper = CIRCLVulnerabilityLookupScraper()
        circl_threats = circl_scraper.fetch_vulnerabilities(
            sources=[k for k in CIRCL_DB_SOURCE if k not in circl_off], max_per_source=25)
        circl_scraper.save_to_json()
        _extend(all_threats, circl_threats, 'CIRCL')
        source_counts['CIRCL'] = len(circl_threats)
        print(f"   ✅ Collected {len(circl_threats)} CIRCL threats")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['CIRCL'] = 0
        failed_sources.append('CIRCL')

    # EUVD Scraper (ENISA)
    print("\n🇪🇺 EUVD Scraper...")
    try:
        if only and 'EUVD' not in only:
            raise _SkippedSource()
        euvd_scraper = EUVDScraper()
        euvd_threats = euvd_scraper.fetch_vulnerabilities(max_per_query=euvd_max_per_query)
        euvd_scraper.save_to_json()
        _extend(all_threats, euvd_threats, 'EUVD')
        source_counts['EUVD'] = len(euvd_threats)
        print(f"   ✅ Collected {len(euvd_threats)} EUVD threats")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['EUVD'] = 0
        failed_sources.append('EUVD')

    # MITRE ATLAS (techniques and case studies against AI systems)
    print("\n🧠 MITRE ATLAS Scraper...")
    try:
        if only and 'ATLAS' not in only:
            raise _SkippedSource()
        atlas_scraper = AtlasScraper()
        atlas_threats = atlas_scraper.fetch(limit=test_limit)
        atlas_scraper.save_to_json()
        _extend(all_threats, atlas_threats, 'ATLAS')
        source_counts['ATLAS'] = len(atlas_threats)
        print(f"   ✅ Collected {len(atlas_threats)} ATLAS records (release {atlas_scraper.ref})")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['ATLAS'] = 0
        failed_sources.append('ATLAS')

    # GHSA / OSV advisories for the listed AI packages
    print("\n📦 GHSA / OSV Scraper...")
    try:
        if only and 'OSV' not in only:
            raise _SkippedSource()
        osv_scraper = OSVScraper(nvd_dates=_nvd_publication_dates(db_path))
        osv_threats = osv_scraper.fetch(limit=test_limit)
        osv_scraper.save_to_json()
        _extend(all_threats, osv_threats, 'OSV')
        source_counts['OSV'] = len(osv_threats)
        print(f"   ✅ Collected {len(osv_threats)} GHSA/OSV advisories for "
              f"{len(osv_scraper.packages)} packages (skipped: {osv_scraper.stats['skipped']}, "
              f"non-GHSA aliases of a collected GHSA: "
              f"{len(osv_scraper.stats['non_ghsa_alias_of_collected_ghsa'])})")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['OSV'] = 0
        failed_sources.append('OSV')

    # CISA KEV (enrichment only - applied after storage)
    print("\n🚨 CISA KEV catalog...")
    kev_entries = None
    try:
        if only and 'KEV' not in only:
            raise _SkippedSource()
        kev_scraper = KEVScraper()
        kev_entries = kev_scraper.fetch(limit=test_limit)
        kev_scraper.save_to_json()
        source_counts['KEV'] = len(kev_entries)
        print(f"   ✅ Fetched {len(kev_entries)} KEV entries (catalog {kev_scraper.catalog_version}) "
              f"- enrichment, not new rows")
    except _SkippedSource:
        print("   ⏭️ Skipped (not selected with --only)")
    except Exception as e:
        print(f"   ❌ Error: {e}")
        source_counts['KEV'] = 0
        failed_sources.append('KEV')

    print(f"\n✅ SCRAPING COMPLETE")
    print(f"   Total threats collected: {len(all_threats)}")
    print(f"\n   Sources breakdown:")
    for source, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True):
        print(f"      - {source:<20} : {count:3d}")
    
    # STEP 2: CLASSIFY
    print("\n[STEP 2/3] CLASSIFYING THREATS...")
    print("-" * 70)
    
    classifier = ImprovedThreatClassifier()
    
    classified_threats = []
    for threat in all_threats:
        # Use the improved classifier with dict input
        threat_type = classifier.classify(threat)
        threat['threat_type'] = threat_type
        # AI relevance (core/relevance.py): explicit AI term on word boundaries,
        # AI-as-a-tool / credit sentences ignored; a category match alone no
        # longer counts. Off-topic threats are kept (quarantined), never dropped.
        threat['ai_relevant'], threat['relevance_reason'] = assess_relevance(threat)
        classified_threats.append(threat)
    
    relevant = sum(1 for t in classified_threats if t.get('ai_relevant'))
    print(f"✅ CLASSIFICATION COMPLETE")
    print(f"   Total classified: {len(classified_threats)} "
          f"(AI-relevant: {relevant}, kept apart as not relevant: {len(classified_threats) - relevant})")
    print("   threat_type is a legacy field (old keyword classification, kept for the old")
    print("   routes, not used by the dashboards). The three axes - weakness class (CWE),")
    print("   OWASP LLM 2025, OWASP Agentic 2026 - are computed for the new rows in step 3.")
    
    # STEP 3: STORE IN DATABASE
    print("\n[STEP 3/3] STORING IN DATABASE...")
    print("-" * 70)
    
    # One transaction for the whole step: the new rows, their enrichment,
    # the KEV marks and the duplicate links are committed together, at the
    # end. A failure or an interruption before that leaves the database as
    # it was. Each new row is enriched right after its insert, inside its
    # own savepoint: a row whose enrichment could not be done (CWE lookup:
    # call budget spent, network error; or an error in the enrichment) is
    # rolled back to it and not stored; its pipeline source is reported
    # failed and stays due for the next run (core.collection_schedule).
    # Rows are enriched before duplicates are linked: the reference of a
    # group depends on relevance and KEV (core.data_quality).
    from core.enrichment import enrich_rows, report_counts
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    cursor.execute("BEGIN")
    lookups = make_lookups(db_path, enrich_max_calls, enrich_get) if enrich else None
    from core import range_sources as RS
    range_src = None
    if ranges:
        range_src = ranges_sources or RS.RangeSources(
            os.path.join(os.path.dirname(os.path.abspath(db_path)), "range_cache"), max_calls=ranges_max_calls)
    range_new, range_retried = [], []   # range states of the new rows, of the rows tried again

    success = 0
    updated = 0
    duplicates = 0
    new_ids = []          # rows inserted and committed by this run
    enriched = []         # enrichment entries of those rows
    withheld = []         # new rows not stored: their enrichment could not be done

    try:
        for threat in classified_threats:
            in_savepoint = False
            try:
                # Prepare data
                threat_id = threat.get('threat_id', 'UNKNOWN-' + str(success))
                title = threat.get('title', '')[:200]
                description = (threat.get('description', '') or '')[:MAX_DESCRIPTION_CHARS]
                test_payload = (threat.get('test_payload', '') or '')[:500]
                detection_keywords = json.dumps(threat.get('detection_keywords', []))
                threat_type = threat.get('threat_type', 'other')
                severity = threat.get('severity', 'unknown')
                source = threat.get('source', 'Unknown')
                url = threat.get('url', '')
                collected_at = threat.get('collected_at', datetime.now().isoformat())
                ai_relevant = threat.get('ai_relevant', False)
                source_language = threat.get('source_language')
                severity = normalize_severity(severity)
                severity_source = threat.get('severity_source') or 'unknown'
                cvss_score = parse_cvss_score(threat.get('cvss_score'))
                # "none" only with a 0.0 score; no "cvss" source without a score or a severity
                severity, severity_source = coherent_severity(severity, severity_source, cvss_score)
                published_at, published_precision = published_with_precision(
                    threat.get('published'), threat.get('published_granularity'))
                if published_at is None and source == 'ArXiv':
                    published_at, published_precision = arxiv_published_month(threat_id)
                aliases = parse_aliases(threat.get('cve_aliases'))
                is_synthetic = bool(threat.get('is_synthetic', source in SYNTHETIC_SOURCES))
                # No canonical id for synthetic rows: an invented id must never be
                # linked to a real threat that happens to carry the same number.
                canonical = None if is_synthetic else canonical_id(threat_id, aliases, title)

                translation = translate_threat_fields(title, description, source_language)

                upsert = source in UPSERT_SOURCES
                existed = upsert and cursor.execute(
                    'SELECT 1 FROM threats WHERE threat_id = ? AND source = ?',
                    (threat_id, source)).fetchone() is not None
                on_conflict = ''
                if upsert:
                    on_conflict = (' ON CONFLICT(threat_id) DO UPDATE SET '
                                   + ', '.join(f'{c} = excluded.{c}' for c in _UPSERT_COLUMNS)
                                   + ' WHERE threats.source = excluded.source')

                cursor.execute("SAVEPOINT store_row")
                in_savepoint = True
                cursor.execute('''
                INSERT INTO threats
                (threat_id, title, description, test_payload, detection_keywords,
                 threat_type, severity, source, url, collected_at, ai_relevant,
                 source_language, title_translated, description_translated, translated_at,
                 severity_source, cvss_score, published_at, published_precision,
                 cve_aliases, canonical_id, is_synthetic, relevance_reason,
                 cvss_vector, severity_label, item_type, cwe_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''' + on_conflict, (
                    threat_id,
                    title,
                    description,
                    test_payload,
                    detection_keywords,
                    threat_type,
                    severity,
                    source,
                    url,
                    collected_at,
                    ai_relevant,
                    source_language,
                    translation['title_translated'],
                    translation['description_translated'],
                    translation['translated_at'],
                    severity_source,
                    cvss_score,
                    published_at,
                    published_precision,
                    json.dumps(aliases) if aliases else None,
                    canonical,
                    is_synthetic,
                    threat.get('relevance_reason'),
                    threat.get('cvss_vector'),
                    threat.get('severity_label'),
                    threat.get('item_type') or item_type_for(source, threat_id),
                    json.dumps(threat['cwe_ids']) if threat.get('cwe_ids') is not None else None,
                ))

                if existed:
                    updated += 1
                elif upsert and cursor.rowcount == 0:
                    duplicates += 1  # same threat_id held by another source: left as is
                else:
                    entry = None
                    if lookups is not None:
                        cpes = {threat_id: threat['cpes']} if threat.get('cpes') is not None else None
                        try:
                            rows = enrich_rows(conn, [threat_id], lookups, cpes)["rows"]
                        except Exception as e:  # enrichment failed for this row: not stored
                            rows = [{"threat_id": threat_id, "source": source,
                                     "classified": f"pending (enrichment error: {type(e).__name__})"}]
                        entry = rows[0] if rows else None
                    if entry and "pending" in entry.get("classified", ""):
                        cursor.execute("ROLLBACK TO store_row")
                        entry["pipeline_source"] = threat.get(PIPELINE_SOURCE_KEY)
                        withheld.append(entry)
                    else:
                        success += 1
                        new_ids.append(threat_id)
                        if entry:
                            enriched.append(entry)
                        if range_src is not None:
                            r = store_ranges(conn, range_src, threat_id, threat)
                            if r:
                                range_new.append(r)
                cursor.execute("RELEASE store_row")
                in_savepoint = False
        
            except sqlite3.IntegrityError:
                duplicates += 1
            except Exception as e:
                print(f"   Error inserting {threat.get('threat_id', 'unknown')}: {e}")
            finally:
                if in_savepoint:  # the row's insert failed: undo it alone
                    cursor.execute("ROLLBACK TO store_row")
                    cursor.execute("RELEASE store_row")

        if kev_entries is not None:
            kev_stats = enrich_kev(conn, kev_entries, reset_missing=not test_limit)
            print(f"   KEV: {kev_stats['matched_rows']} rows known exploited "
                  f"({kev_stats['changed_rows']} changed) from {kev_stats['kev_entries']} entries")
        # the rows still waiting for their ranges, oldest check first, within the call budget
        if range_src is not None:
            for row in RS.pending_rows(conn, exclude=new_ids):
                if not range_src.offline and range_src.calls >= range_src.max_calls:
                    break
                r = store_ranges(conn, range_src, row["threat_id"], None, fresh=True)
                if r:
                    range_retried.append(r)
        # relevant only through "LLM" in a file name, path or identifier: kept, marked to review
        flag_identifier_only(conn, new_ids)
        dup_stats = link_duplicates(conn)
        conn.commit()
    except BaseException:
        conn.rollback()
        conn.close()
        raise
    range_report = None
    if range_src is not None:
        range_src.close()
        conn2 = sqlite3.connect(db_path)
        try:
            still = RS.count_pending(conn2)
        finally:
            conn2.close()
        range_report = {"new_rows": RS.summary(range_new), "retried": RS.summary(range_retried),
                        "pending_after": still, "live_calls": range_src.calls,
                        "lookups": dict(range_src.lookups)}
        n, t = range_report["new_rows"], range_report["retried"]
        print(f"   Version ranges: new rows {n['loaded']} loaded, {n['pending']} pending, "
              f"{n['no_source']} without a range source ({n['ranges']} ranges); tried again {t['rows']} "
              f"pending rows, {t['loaded']} now loaded; {still} rows pending in all "
              f"({range_src.calls} live calls)")
    if lookups is not None:
        lookups.save()
        report = {"rows": enriched, "withheld": withheld, "counts": report_counts(enriched, lookups),
                  "lookups": lookups.log}
        report["counts"]["withheld"] = len(withheld)
        log = write_enrichment_log(report)
        print(f"   Enrichment of the {len(new_ids)} new rows: {report['counts']} (log {log})")
        if withheld:
            by_source = {}
            for w in withheld:
                by_source[w["pipeline_source"]] = by_source.get(w["pipeline_source"], 0) + 1
            print(f"   NOT STORED: {len(withheld)} new rows whose enrichment could not be done "
                  f"({', '.join(f'{s} {n}' for s, n in sorted(by_source.items(), key=lambda x: str(x[0])))}); "
                  "these sources are reported failed and stay due for the next run")
            for s in sorted(by_source, key=str):
                if s and s not in failed_sources:
                    failed_sources.append(s)
        if new_ids:
            print_axes_summary(axes_summary(conn, new_ids))
    conn.close()

    print(f"✅ DATABASE STORAGE COMPLETE")
    print(f"   Duplicates linked by canonical id: {dup_stats['linked_rows']} rows "
          f"in {dup_stats['groups']} groups (nothing deleted)")
    print(f"   Inserted: {success}")
    print(f"   Updated in place ({', '.join(UPSERT_SOURCES)}): {updated}")
    print(f"   Duplicates (skipped): {duplicates}")
    
    # FINAL SUMMARY
    print("\n" + "=" * 70)
    print("✅ PIPELINE EXECUTION COMPLETE !")
    print("=" * 70)
    print(f"\n📊 FINAL STATISTICS:")
    print(f"   Total threats: {len(classified_threats)}")
    print(f"   Total stored: {success}")
    print(f"\n   Sources: {', '.join([f'{s}({c})' for s,c in source_counts.items()])}")
    print(f"\n💾 Output files:")
    print(f"   - data/raw_cves.json")
    print(f"   - data/raw_github.json")
    print(f"   - data/raw_arxiv.json")
    print(f"   - data/raw_mitre.json")
    print(f"   - data/raw_nvd.json")
    print(f"   - data/raw_opencti.json")
    print(f"   - data/raw_circl_vulnerability_lookup.json")
    print(f"   - data/raw_euvd.json")
    print(f"   - data/raw_atlas.json")
    print(f"   - data/raw_osv.json")
    print(f"   - {db_path}")
    print("\n" + "=" * 70)
    return {"source_counts": source_counts, "failed_sources": failed_sources,
            "inserted": success, "updated": updated, "withheld": len(withheld), "ranges": range_report}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Collect, classify and store CTI threats")
    parser.add_argument(
        "--include-synthetic", action="store_true",
        help="also run the synthetic placeholder sources (Censys, OpenCTI); their rows "
             "are stored with is_synthetic=1 and hidden from the catalog by default",
    )
    parser.add_argument(
        "--only", nargs="+", metavar="SOURCE",
        help=f"collect only these sources (among: {', '.join(PIPELINE_SOURCES)})",
    )
    parser.add_argument(
        "--nvd-since", metavar="YYYY-MM-DD",
        help="start the NVD collection at this publication date instead of its saved "
             "state (first run or backfill; split into 120-day windows)",
    )
    parser.add_argument(
        "--nvd-max-results", type=int, default=2000,
        help="cap on NVD CVEs per run (default 2000); if reached, the NVD state is not "
             "advanced and the same period is fetched again next time",
    )
    parser.add_argument(
        "--euvd-max-per-query", type=int, metavar="N",
        help="EUVD results read per search query, 100 per page (default 1000, or "
             "ASIF_EUVD_MAX_PER_QUERY); the run says when a query had more",
    )
    parser.add_argument(
        "--include-disabled", action="store_true",
        help=include_disabled_help(),
    )
    parser.add_argument(
        "--db", default=DEFAULT_DB_PATH,
        help="database to write (default data/threats.db; use a copy for test collections)",
    )
    parser.add_argument(
        "--ranges-max-calls", type=int, default=300, metavar="N",
        help="live calls (NVD, CVE Services, OSV) for the version ranges of the new rows and of the "
             "rows still pending, per run (default 300); a row not reached stays pending",
    )
    parser.add_argument(
        "--test-limit", type=int, metavar="N",
        help="keep at most N records from each new source (ATLAS): limited test collection",
    )
    args = parser.parse_args()
    since = None
    if args.nvd_since:
        from datetime import timezone
        since = datetime.strptime(args.nvd_since, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    from core.write_lock import EXIT_LOCKED, WriteLockBusy
    try:
        run_pipeline(include_synthetic=args.include_synthetic, only=args.only, nvd_since=since,
                     nvd_max_results=args.nvd_max_results, db_path=args.db,
                     test_limit=args.test_limit, include_disabled=args.include_disabled,
                     euvd_max_per_query=args.euvd_max_per_query, ranges_max_calls=args.ranges_max_calls)
    except WriteLockBusy as e:
        print(f"STOPPED: {e}", file=sys.stderr)
        sys.exit(EXIT_LOCKED)