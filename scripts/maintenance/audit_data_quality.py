"""
Read-only data-quality audit of the threat catalog (Vague D1, part 1).

Opens data/threats.db in SQLite read-only mode (mode=ro) - nothing is
modified - and reports:
  1. distributions: source, threat_type, ai_relevant, severity, source x ai_relevant
  2. share of `other` among ai_relevant / non-relevant threats
  3. per source: how severity is produced (documented from the scraper
     code, see SEVERITY_PROVENANCE) and its value distribution
  4. probable duplicates: same CVE id (regex over id, title, description,
     url) and same normalized title
  5. date coverage: which column means what, publication dates available
  6. why NVD yields 0 new threats per run (diagnosis only)
  7. a fixed-seed sample of 20 ai_relevant threats left in `other`

Usage (repo root):
    python scripts/maintenance/audit_data_quality.py
    python scripts/maintenance/audit_data_quality.py --json
    python scripts/maintenance/audit_data_quality.py --db path/to/threats.db
"""

import argparse
import glob
import json
import os
import random
import re
import sqlite3
import sys
from collections import Counter, defaultdict

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
SAMPLE_SEED = 20261210

# How each source's `severity` is produced - read from the scraper code
# (file and function given so it can be re-checked). kind:
#   cvss      derived from a CVSS rating (score or vendor CVSS severity)
#   vendor    the publisher's own qualitative rating, not CVSS
#   estimated heuristic unrelated to impact measurement
#   default   constant value for every record
#   manual    hardcoded by hand (synthetic sources)
#   none      never set (always 'unknown')
#   not_applicable  the item has no severity by nature (tool, research,
#                   technique) - 'unknown' with severity_source not_applicable
SEVERITY_PROVENANCE = {
    "CVE": ("cvss", "scrapers/cve_scraper.py: CVSS baseSeverity from the record's metrics "
                    "(v3.1/v3.0/v4 keys tried in order); 'unknown' if none."),
    "NVD": ("cvss", "scrapers/nvd_scraper.py _get_severity: cvssMetricV31 then V30 baseSeverity; "
                    "'unknown' if no CVSS v3 (CVSS v2-only records - all the old CVEs NVD returns - "
                    "end up 'unknown'); 'medium' if a v3 metric lacks baseSeverity."),
    "EUVD": ("cvss", "scrapers/euvd_scraper.py _severity_from_score: CVSS baseScore -> standard "
                     "thresholds (9.0/7.0/4.0/0.1); 'unknown' if no score. The score itself is not stored."),
    "JVN": ("cvss", "scrapers/circl_vulnerability_lookup_scraper.py _parse_jvndb: JVN's own "
                    "sec:cvss @severity; 'unknown' if absent."),
    "CNVD": ("vendor", "circl_vulnerability_lookup_scraper.py _parse_cnvd: CNVD's Chinese rating "
                       "(超危/严重 -> critical, 高 high, 中 medium, 低 low), not a CVSS score."),
    "FSTEC": ("vendor", "circl_vulnerability_lookup_scraper.py _parse_fstec: FSTEC's Russian danger "
                        "level text (Критический/Высокий/Средний/Низкий), not a CVSS score."),
    "CERT-FR": ("none", "circl_vulnerability_lookup_scraper.py _parse_certfr: CERT-FR advisories carry "
                        "no rating - always 'unknown'."),
    "GitHub": ("not_applicable", "scrapers/github_scraper.py: a repository is a tool - 'unknown', "
                                 "severity_source not_applicable (GitHub stars until 2026-12-11)."),
    "ArXiv": ("not_applicable", "scrapers/arxiv_scraper.py: a paper is research - 'unknown', "
                                "severity_source not_applicable ('medium' for every paper until 2026-12-11)."),
    "MITRE ATT&CK": ("estimated", "scrapers/mitre_scraper.py _get_severity: number of platforms "
                                  "(>=3 critical, 2 high, else medium) - breadth, not impact."),
    "Censys": ("manual", "scrapers/censys_scraper.py _get_severity: keyword rule on a hardcoded "
                         "exposure type. SYNTHETIC source (credentials return 401 - see README)."),
    "OpenCTI": ("manual", "scrapers/opencti_scraper.py: hardcoded threat_level per placeholder feed. "
                          "SYNTHETIC source."),
    "MISP": ("manual", "scrapers/misp_scraper.py: hardcoded per entry; scraper not wired into the "
                       "pipeline."),
    "MITRE ATLAS": ("not_applicable", "scrapers/atlas_scraper.py: techniques and case studies are "
                                      "not rated - 'unknown', severity_source not_applicable."),
    "GHSA": ("cvss", "scrapers/osv_scraper.py: CVSS base score computed from the published vector "
                     "(severity_source cvss_computed); GHSA label when there is no vector."),
    "OSV": ("cvss", "scrapers/osv_scraper.py: as GHSA; MAL-* malicious-package reports not_applicable."),
}

DATE_COLUMNS = {
    "collected_at": "when the scraper fetched the record (scraper-side datetime.now()) - a "
                    "collection date, not the threat's publication date",
    "created_at": "when the row was inserted (SQLite DEFAULT CURRENT_TIMESTAMP) - insertion date",
    "translated_at": "when the translation was computed (CIRCL non-English sources only)",
}

NVD_DIAGNOSIS = (
    "scrapers/nvd_scraper.py fetch_cves() calls the NVD API 2.0 with only "
    "{'startIndex': 0, 'resultsPerPage': 200}: no pubStartDate/lastModStartDate window and no "
    "keyword filter (the keywords list is printed but never sent). NVD returns CVEs in "
    "ascending order of publication, so every run receives the same 200 oldest CVEs "
    "(CVE-1999-*) and keeps the first 100 with an English description - all already in "
    "the database, hence 0 new. Fix (part 2/D2, not done here): a pubStartDate/pubEndDate or "
    "lastModStartDate/lastModEndDate window starting at the last collection (NVD caps a "
    "window at 120 days), plus pagination."
)


# Rows that are not real collected threats. The first two patterns are
# hand-written seed examples from the project's first run (2026-03-23):
# sequential ids that don't exist upstream (e.g. CVE-2024-1001 titled
# "Prompt injection vulnerability in Claude API" - the real CVE-2024-1001
# is unrelated). Censys and OpenCTI are synthetic sources (README, Known
# Limitations).
_SYNTHETIC_PATTERNS = [
    (re.compile(r"^ARX-\d{4}-\d{3}$"), "hand-written ArXiv seed ids (real ids look like ARX-2412.02323v2)"),
    (re.compile(r"^CVE-2024-10(0[1-9]|10)$"), "hand-written CVE seed rows (sequential CVE-2024-1001..1010, invented titles)"),
]
# Every row of these sources is synthetic, whatever its id format (the
# OpenCTI placeholder scraper used both OPENCTI-00x and CTI-CTI-00x ids).
_SYNTHETIC_SOURCES = {
    "Censys": "Censys: synthetic source (placeholder data, API returns 401)",
    "OpenCTI": "OpenCTI: synthetic source (placeholder feeds)",
}


def synthetic_reason(row):
    if row.get("source") in _SYNTHETIC_SOURCES:
        return _SYNTHETIC_SOURCES[row["source"]]
    for regex, reason in _SYNTHETIC_PATTERNS:
        if regex.match(row.get("threat_id") or ""):
            return reason
    return None


def normalize_title(title):
    return re.sub(r"[^a-z0-9]+", " ", (title or "").lower()).strip()


def pct(n, d):
    return round(100.0 * n / d, 1) if d else None


def connect_readonly(path):
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    uri = "file:" + os.path.abspath(path).replace("\\", "/") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def raw_publication_coverage(data_dir):
    """Publication dates present in the last run's raw scraper dumps
    (data/raw_*.json) - produced by the scrapers but never stored in the DB."""
    coverage = {}
    for path in sorted(glob.glob(os.path.join(data_dir, "raw_*.json"))):
        try:
            with open(path, encoding="utf-8") as f:
                records = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(records, list):
            continue
        by_source = defaultdict(lambda: [0, 0])
        for r in records:
            if not isinstance(r, dict):
                continue
            src = r.get("source", "?")
            by_source[src][0] += 1
            if r.get("published"):
                by_source[src][1] += 1
        for src, (total, with_pub) in by_source.items():
            agg = coverage.setdefault(src, {"raw_records": 0, "with_published": 0, "files": []})
            agg["raw_records"] += total
            agg["with_published"] += with_pub
            agg["files"].append(os.path.basename(path))
    return coverage


def audit(db_path, data_dir):
    conn = connect_readonly(db_path)
    rows = [dict(r) for r in conn.execute("SELECT * FROM threats")]
    columns = [r[1] for r in conn.execute("PRAGMA table_info(threats)")]
    conn.close()
    total = len(rows)

    def dist(key):
        return dict(Counter(str(r.get(key)) for r in rows).most_common())

    # 1. distributions
    ai = lambda r: bool(r.get("ai_relevant"))  # noqa: E731
    source_x_ai = {}
    for r in rows:
        s = source_x_ai.setdefault(r["source"], {"total": 0, "ai_relevant": 0})
        s["total"] += 1
        s["ai_relevant"] += ai(r)
    for s in source_x_ai.values():
        s["ai_relevant_pct"] = pct(s["ai_relevant"], s["total"])
    type_x_ai = {}
    for r in rows:
        t = type_x_ai.setdefault(r["threat_type"], {"total": 0, "ai_relevant": 0})
        t["total"] += 1
        t["ai_relevant"] += ai(r)

    # 2. other share
    relevant = [r for r in rows if ai(r)]
    irrelevant = [r for r in rows if not ai(r)]
    other_share = {
        "ai_relevant": {"total": len(relevant),
                        "other": sum(r["threat_type"] == "other" for r in relevant)},
        "not_relevant": {"total": len(irrelevant),
                         "other": sum(r["threat_type"] == "other" for r in irrelevant)},
    }
    for v in other_share.values():
        v["other_pct"] = pct(v["other"], v["total"])

    # 3. severity provenance
    severity_by_source = {}
    for src in sorted({r["source"] for r in rows}):
        src_rows = [r for r in rows if r["source"] == src]
        counts = Counter(r["severity"] for r in src_rows)
        kind, how = SEVERITY_PROVENANCE.get(src, ("undocumented", "no scraper documented"))
        default_like = len(src_rows) if kind in ("default", "manual") else 0
        severity_by_source[src] = {
            "kind": kind,
            "how": how,
            "total": len(src_rows),
            "values": dict(counts.most_common()),
            "unknown_pct": pct(counts.get("unknown", 0), len(src_rows)),
            "default_or_manual_pct": pct(default_like, len(src_rows)),
        }
    kind_totals = Counter()
    for v in severity_by_source.values():
        if v["kind"] == "not_applicable":
            kind_totals["not_applicable"] += v["total"]
            continue
        measured = v["total"] - v["values"].get("unknown", 0)
        kind_totals[v["kind"] if v["kind"] in ("estimated", "default", "manual") else
                    ("measured" if v["kind"] in ("cvss", "vendor") else "unknown")] += measured
        kind_totals["unknown"] += v["values"].get("unknown", 0)
    severity_summary = {k: {"rows": n, "pct": pct(n, total)} for k, n in kind_totals.most_common()}

    # 4. duplicates
    cve_to_rows = defaultdict(list)
    for r in rows:
        blob = " ".join(str(r.get(k) or "") for k in ("threat_id", "title", "description", "url"))
        for cve in {c.upper() for c in CVE_RE.findall(blob)}:
            cve_to_rows[cve].append(r)
    rows_with_cve = {r["id"] for rs in cve_to_rows.values() for r in rs}
    cve_groups = {c: rs for c, rs in cve_to_rows.items() if len({r["id"] for r in rs}) > 1}
    cross_source = {c: rs for c, rs in cve_groups.items() if len({r["source"] for r in rs}) > 1}
    pair_counter = Counter()
    for rs in cross_source.values():
        srcs = sorted({r["source"] for r in rs})
        for i in range(len(srcs)):
            for j in range(i + 1, len(srcs)):
                pair_counter[f"{srcs[i]} + {srcs[j]}"] += 1
    multi_cve_rows = sum(1 for r in rows if len({c.upper() for c in CVE_RE.findall(
        " ".join(str(r.get(k) or "") for k in ("threat_id", "title", "description", "url")))}) > 1)
    title_groups = defaultdict(list)
    for r in rows:
        nt = normalize_title(r["title"])
        if len(nt) >= 8:
            title_groups[nt].append(r)
    title_dups = {t: rs for t, rs in title_groups.items() if len(rs) > 1}
    duplicates = {
        "rows_mentioning_a_cve": len(rows_with_cve),
        "rows_mentioning_several_cves": multi_cve_rows,
        "cve_ids_on_several_rows": len(cve_groups),
        "rows_in_cve_groups": len({r["id"] for rs in cve_groups.values() for r in rs}),
        "cve_ids_across_sources": len(cross_source),
        "cross_source_pairs": dict(pair_counter.most_common()),
        "cve_examples": [
            {"cve": c, "rows": [f"{r['source']}:{r['threat_id']}" for r in rs]}
            for c, rs in sorted(cross_source.items())[:8]
        ],
        "same_normalized_title_groups": len(title_dups),
        "rows_in_title_groups": sum(len(rs) for rs in title_dups.values()),
        "title_examples": [
            {"title": rs[0]["title"][:80], "rows": [f"{r['source']}:{r['threat_id']}" for r in rs]}
            for _, rs in sorted(title_dups.items(), key=lambda kv: -len(kv[1]))[:6]
        ],
    }

    # 5. dates
    raw_cov = raw_publication_coverage(data_dir)
    collected = sorted(str(r["collected_at"])[:10] for r in rows if r.get("collected_at"))
    dates = {
        "columns": {c: DATE_COLUMNS[c] for c in DATE_COLUMNS if c in columns},
        "publication_date_column_in_db": "published_at" in columns or "published" in columns,
        "rows_with_publication_date": 0 if "published" not in columns and "published_at" not in columns else None,
        "finding": ("The CVE, EUVD, ArXiv and CIRCL (CNVD, FSTEC, JVN, CERT-FR) scrapers produce a "
                    "'published' field, but pipeline/process.py (STEP 3 INSERT) never stores it and the "
                    "threats table has no column for it: 0 rows have a publication date. The raw dumps "
                    "of the last run (data/raw_*.json) still hold it for the records they contain."),
        "raw_dump_publication_coverage": raw_cov,
        "collected_at_range": [collected[0], collected[-1]] if collected else None,
        "collection_days": dict(Counter(collected).most_common()),
    }

    # 6. NVD
    nvd_rows = [r for r in rows if r["source"] == "NVD"]
    nvd_years = Counter()
    for r in nvd_rows:
        m = CVE_RE.search(r["threat_id"] or "")
        nvd_years[m.group(0).split("-")[1] if m else "?"] += 1
    nvd = {"diagnosis": NVD_DIAGNOSIS, "rows": len(nvd_rows),
           "cve_year_distribution": dict(sorted(nvd_years.items()))}

    # 8. synthetic / placeholder rows
    synthetic = defaultdict(list)
    for r in rows:
        reason = synthetic_reason(r)
        if reason:
            synthetic[reason].append(f"{r['source']}:{r['threat_id']}")
    synthetic_rows = sum(len(v) for v in synthetic.values())
    synthetic_out = {
        "rows": synthetic_rows,
        "pct": pct(synthetic_rows, total),
        "by_reason": {k: {"count": len(v), "examples": v[:5]} for k, v in synthetic.items()},
        "ai_relevant_among_them": sum(1 for r in rows if synthetic_reason(r) and ai(r)),
    }

    # 7. sample
    pool = sorted((r for r in relevant if r["threat_type"] == "other"), key=lambda r: r["id"])
    sample = random.Random(SAMPLE_SEED).sample(pool, min(20, len(pool)))
    sample_out = [
        {"id": r["id"], "threat_id": r["threat_id"], "source": r["source"],
         "title": (r.get("title_translated") or r["title"] or "")[:100],
         "description": (r.get("description_translated") or r["description"] or "")[:220]}
        for r in sorted(sample, key=lambda r: r["id"])
    ]

    return {
        "db": db_path,
        "total_rows": total,
        "distributions": {
            "source": dist("source"),
            "threat_type": dist("threat_type"),
            "ai_relevant": {"true": len(relevant), "false": len(irrelevant)},
            "severity": dist("severity"),
            "source_x_ai_relevant": source_x_ai,
            "threat_type_x_ai_relevant": type_x_ai,
        },
        "other_share": other_share,
        "severity_provenance": severity_by_source,
        "severity_summary": severity_summary,
        "duplicates": duplicates,
        "dates": dates,
        "nvd": nvd,
        "sample_other_ai_relevant": {"seed": SAMPLE_SEED, "pool": len(pool), "items": sample_out},
        "synthetic_rows": synthetic_out,
    }


def print_report(rep):
    total = rep["total_rows"]
    d = rep["distributions"]
    print(f"DATA QUALITY AUDIT - {rep['db']} - {total} threats (read-only)\n")

    print("1. DISTRIBUTIONS")
    print("  By source:      " + ", ".join(f"{k} {v}" for k, v in d["source"].items()))
    print("  By type:        " + ", ".join(f"{k} {v}" for k, v in d["threat_type"].items()))
    print(f"  ai_relevant:    true {d['ai_relevant']['true']} ({pct(d['ai_relevant']['true'], total)}%), "
          f"false {d['ai_relevant']['false']}")
    print("  By severity:    " + ", ".join(f"{k} {v}" for k, v in d["severity"].items()))
    print("  Source x ai_relevant:")
    for src, s in sorted(d["source_x_ai_relevant"].items(), key=lambda kv: -kv[1]["total"]):
        print(f"    {src:<14} {s['ai_relevant']:>4}/{s['total']:<4} ({s['ai_relevant_pct']}%)")
    print("  Type x ai_relevant (any of the 9 categories is ai_relevant by construction):")
    for t, s in sorted(d["threat_type_x_ai_relevant"].items(), key=lambda kv: -kv[1]["total"]):
        print(f"    {t:<26} {s['ai_relevant']:>4}/{s['total']}")

    print("\n2. SHARE OF 'other'")
    for k, v in rep["other_share"].items():
        print(f"  among {k:<13}: {v['other']}/{v['total']} ({v['other_pct']}%)")

    print("\n3. SEVERITY PROVENANCE (from the scraper code)")
    for src, s in sorted(rep["severity_provenance"].items(), key=lambda kv: -kv[1]["total"]):
        print(f"  {src} [{s['kind']}] - {s['total']} rows, unknown {s['unknown_pct']}%, "
              f"default/manual {s['default_or_manual_pct']}%")
        print(f"      values: {s['values']}")
        print(f"      how: {s['how']}")
    print("  Summary (rows):  " + ", ".join(f"{k} {v['rows']} ({v['pct']}%)"
                                            for k, v in rep["severity_summary"].items()))

    dup = rep["duplicates"]
    print("\n4. PROBABLE DUPLICATES")
    print(f"  Rows mentioning a CVE id: {dup['rows_mentioning_a_cve']} "
          f"(of which mentioning several: {dup['rows_mentioning_several_cves']})")
    print(f"  CVE ids found on several rows: {dup['cve_ids_on_several_rows']} "
          f"({dup['rows_in_cve_groups']} rows); across different sources: {dup['cve_ids_across_sources']}")
    print(f"  Cross-source pairs: {dup['cross_source_pairs']}")
    for ex in dup["cve_examples"]:
        print(f"    {ex['cve']}: {', '.join(ex['rows'])}")
    print(f"  Same normalized title: {dup['same_normalized_title_groups']} groups "
          f"({dup['rows_in_title_groups']} rows)")
    for ex in dup["title_examples"]:
        print(f"    '{ex['title']}': {', '.join(ex['rows'])}")

    dt = rep["dates"]
    print("\n5. DATES")
    for col, meaning in dt["columns"].items():
        print(f"  {col}: {meaning}")
    print(f"  Publication date column in DB: {dt['publication_date_column_in_db']} - "
          f"rows with a publication date: {dt['rows_with_publication_date']}")
    print(f"  {dt['finding']}")
    print("  Raw dumps (last run) with 'published':")
    for src, c in sorted(dt["raw_dump_publication_coverage"].items()):
        print(f"    {src:<14} {c['with_published']}/{c['raw_records']}  ({', '.join(c['files'])})")
    print(f"  collected_at range: {dt['collected_at_range']}; per day: {dt['collection_days']}")

    nvd = rep["nvd"]
    print("\n6. NVD: WHY 0 NEW PER RUN")
    print(f"  {nvd['diagnosis']}")
    print(f"  NVD rows in DB: {nvd['rows']}, CVE years: {nvd['cve_year_distribution']}")

    s = rep["sample_other_ai_relevant"]
    print(f"\n7. SAMPLE: 20 ai_relevant threats left in 'other' (seed {s['seed']}, pool {s['pool']})")
    for it in s["items"]:
        print(f"  [{it['id']}] {it['source']} {it['threat_id']}")
        print(f"      {it['title']}")
        print(f"      {it['description']}")

    syn = rep["synthetic_rows"]
    print(f"\n8. SYNTHETIC / PLACEHOLDER ROWS: {syn['rows']} ({syn['pct']}%), "
          f"of which ai_relevant: {syn['ai_relevant_among_them']}")
    for reason, v in syn["by_reason"].items():
        print(f"  {v['count']:>3}  {reason}")
        print(f"       e.g. {', '.join(v['examples'])}")


def main(argv=None):
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser = argparse.ArgumentParser(description="Read-only data-quality audit of the threat catalog")
    parser.add_argument("--db", default=os.path.join(root, "data", "threats.db"))
    parser.add_argument("--data-dir", default=os.path.join(root, "data"),
                        help="where the raw_*.json dumps are (publication-date coverage)")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    rep = audit(args.db, args.data_dir)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print_report(rep)
    return 0


if __name__ == "__main__":
    sys.exit(main())
