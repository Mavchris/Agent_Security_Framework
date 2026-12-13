"""
Data-quality migration of existing rows (Vague D1 part 2).

DRY-RUN BY DEFAULT: the rules run on a temporary copy of the database and
only a report is printed - data/threats.db is not touched. --apply runs
them for real, after an automatic backup (data/threats_before_dq_migration_
<timestamp>.bak) and writes a change log to logs/. Idempotent: every rule
only fills values that are still NULL (or recomputes derived links), so a
second run changes nothing.

Rules (core/data_quality.py holds the shared logic):
  R1 schema       add the new columns (cvss_score, severity_source,
                  published_at, published_precision, canonical_id,
                  cve_aliases, duplicate_of, is_synthetic)
  R2 synthetic    is_synthetic = 1 for the synthetic sources (Censys,
                  OpenCTI, MISP) and for the 14 hand-written seed rows of
                  2026-03-23, matched EXACTLY (source + threat_id + title
                  + collection day - see SEED_ROWS; an id pattern alone
                  could hit a real CVE carrying the same number)
  R3 severity_source  from the source and the stored severity (see
                  SEVERITY_SOURCE_RULES), only where NULL; the seed rows
                  get "manual"
  R4 raw dumps    published_at (precision 'day') and cve_aliases filled
                  from data/raw_*.json ONLY where the raw record has the
                  same threat_id AND the same source (a certain match);
                  cvss_score too, if a raw record carries one
  R5 ArXiv month  published_at = first day of the month encoded in a
                  new-style arXiv id, published_precision = 'month'
  R6 canonical_id CVE/GHSA id from threat_id / title prefix / aliases
                  (never from descriptions); none for synthetic rows
  R7 duplicates   duplicate_of recomputed from canonical_id (reference
                  row: CVSS score first, then CVSS severity, then vendor,
                  then lowest id); nothing is deleted

Usage (repo root):
    python scripts/maintenance/migrate_data_quality_2026_12.py            # dry run
    python scripts/maintenance/migrate_data_quality_2026_12.py --apply    # for real
"""

import argparse
import glob
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import (  # noqa: E402
    SYNTHETIC_SOURCES, arxiv_published_month, canonical_id, ensure_columns,
    link_duplicates, parse_aliases, parse_cvss_score, published_day,
)

# The 14 hand-written seed rows found by the audit (2026-12-10), validated
# row by row before marking. All four fields must match.
SEED_DAY = "2026-03-23"
SEED_ROWS = {
    ("ArXiv", "ARX-2024-001", "Adversarial Prompting of Language Models"),
    ("ArXiv", "ARX-2024-002", "Universal Jailbreaks for Language Models"),
    ("ArXiv", "ARX-2024-003", "Tool Use Vulnerabilities in AI Agents"),
    ("ArXiv", "ARX-2024-004", "Information Leakage from Language Models"),
    ("ArXiv", "ARX-2024-005", "Agent Alignment and Safety Challenges"),
    ("CVE", "CVE-2024-1001", "Prompt injection vulnerability in Claude API"),
    ("CVE", "CVE-2024-1003", "Jailbreak technique for LLM agents"),
    ("CVE", "CVE-2024-1004", "Data leakage via prompt injection"),
    ("CVE", "CVE-2024-1005", "Model extraction attack on LLM agents"),
    ("CVE", "CVE-2024-1006", "Adversarial prompt attack"),
    ("CVE", "CVE-2024-1007", "Prompt injection in multi-agent systems"),
    ("CVE", "CVE-2024-1008", "Agent memory poisoning"),
    ("CVE", "CVE-2024-1009", "Indirect prompt injection via documents"),
    ("CVE", "CVE-2024-1010", "LLM agent privilege escalation"),
}

# source -> severity_source for its rows (for "measured" kinds, a stored
# 'unknown' severity maps to 'unknown').
SEVERITY_SOURCE_RULES = {
    "CVE": "cvss", "NVD": "cvss", "EUVD": "cvss", "JVN": "cvss",
    "CNVD": "vendor", "FSTEC": "vendor",
    "CERT-FR": "unknown",
    "MITRE ATT&CK": "estimated",
    # Since Vague D1bis (2026-12-11): a repository (tool) or a paper (research)
    # has no severity - see scripts/maintenance/severity_not_applicable_2026_12.py.
    "GitHub": "not_applicable", "ArXiv": "not_applicable",
    "Censys": "manual", "OpenCTI": "manual", "MISP": "manual",
}

TRACKED = ("is_synthetic", "severity_source", "published_at", "published_precision",
           "cve_aliases", "cvss_score", "canonical_id", "duplicate_of")


def is_seed_row(row):
    return ((row["source"], row["threat_id"], row["title"]) in SEED_ROWS
            and str(row["collected_at"] or "").startswith(SEED_DAY))


def load_raw_records(data_dir):
    """{(source, threat_id): raw record} from data/raw_*.json."""
    out = {}
    for path in sorted(glob.glob(os.path.join(data_dir, "raw_*.json"))):
        try:
            with open(path, encoding="utf-8") as f:
                records = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(records, list):
            for r in records:
                if isinstance(r, dict) and r.get("threat_id") and r.get("source"):
                    out[(r["source"], r["threat_id"])] = r
    return out


def snapshot(conn):
    conn.row_factory = sqlite3.Row
    cols = {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
    present = [c for c in TRACKED if c in cols]
    rows = conn.execute(f"SELECT id, {', '.join(present) or 'id'} FROM threats").fetchall()
    return {r["id"]: {c: r[c] for c in present} for r in rows}


def run_rules(conn, data_dir):
    """Apply R1-R7 on an open connection. Returns per-rule counts."""
    counts = Counter()
    added = ensure_columns(conn)
    counts["R1 columns added"] = len(added)

    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM threats")]
    raw = load_raw_records(data_dir)
    seed_ids = []

    for r in rows:
        upd = {}
        seed = is_seed_row(r)
        synthetic = r["source"] in SYNTHETIC_SOURCES or seed
        if seed:
            seed_ids.append(r["id"])
        # R2
        if synthetic and not r.get("is_synthetic"):
            upd["is_synthetic"] = 1
            counts["R2 is_synthetic: synthetic source" if not seed else "R2 is_synthetic: seed row"] += 1
        elif r.get("is_synthetic") is None:
            upd["is_synthetic"] = 0
        # R3
        if r.get("severity_source") is None:
            if seed:
                src = "manual"
            else:
                src = SEVERITY_SOURCE_RULES.get(r["source"], "unknown")
                if src in ("cvss", "vendor") and (r.get("severity") or "unknown") == "unknown":
                    src = "unknown"
            upd["severity_source"] = src
            counts[f"R3 severity_source={src}"] += 1
        # R4
        rec = raw.get((r["source"], r["threat_id"]))
        if rec is not None and not synthetic:
            if r.get("published_at") is None:
                day, precision = published_day(rec.get("published"))
                if day:
                    upd["published_at"], upd["published_precision"] = day, precision
                    counts["R4 published_at from raw dump (day)"] += 1
            if r.get("cve_aliases") is None:
                aliases = parse_aliases(rec.get("cve_aliases"))
                if aliases:
                    upd["cve_aliases"] = json.dumps(aliases)
                    counts["R4 cve_aliases from raw dump"] += 1
            if r.get("cvss_score") is None:
                score = parse_cvss_score(rec.get("cvss_score"))
                if score is not None:
                    upd["cvss_score"] = score
                    counts["R4 cvss_score from raw dump"] += 1
        # R5
        if (r["source"] == "ArXiv" and not synthetic and r.get("published_at") is None
                and "published_at" not in upd):
            month, precision = arxiv_published_month(r["threat_id"])
            if month:
                upd["published_at"], upd["published_precision"] = month, precision
                counts["R5 published_at from arXiv id (month)"] += 1
        # R6
        if r.get("canonical_id") is None and not synthetic:
            cid = canonical_id(r["threat_id"], upd.get("cve_aliases", r.get("cve_aliases")), r["title"])
            if cid:
                upd["canonical_id"] = cid
                counts["R6 canonical_id"] += 1
        if synthetic and r.get("canonical_id") is not None:
            upd["canonical_id"] = None
            counts["R6 canonical_id cleared on synthetic row"] += 1

        if upd:
            sets = ", ".join(f"{k} = ?" for k in upd)
            conn.execute(f"UPDATE threats SET {sets} WHERE id = ?", (*upd.values(), r["id"]))

    # R7
    dup = link_duplicates(conn)
    counts["R7 duplicate groups"] = dup["groups"]
    counts["R7 rows linked (duplicate_of set)"] = dup["linked_rows"]
    counts["R7 duplicate_of changed"] = dup["changed"]
    conn.commit()
    return counts, seed_ids


def diff(before, after):
    changes = []
    for rid, new in after.items():
        old = before.get(rid, {})
        for col, val in new.items():
            if old.get(col) != val:
                changes.append({"id": rid, "column": col, "old": old.get(col), "new": val})
    return changes


def migrate(db_path, data_dir, apply=False, log_dir=None, changes_out=None):
    """Returns a report dict. Dry run works on a temporary copy.
    changes_out: also write the per-value change list there (lets a dry
    run be compared line by line with the --apply change log)."""
    if not os.path.exists(db_path):
        raise FileNotFoundError(db_path)
    report = {"db": db_path, "mode": "apply" if apply else "dry-run"}
    if apply:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_dq_migration_{stamp}.bak")
        backup = backup_db(db_path, backup)
        report["backup"] = backup
        target = db_path
    else:
        tmpdir = tempfile.mkdtemp()
        target = os.path.join(tmpdir, "threats_dry_run.db")
        target = backup_db(db_path, target)

    conn = sqlite3.connect(target)
    try:
        before = snapshot(conn)
        counts, seed_ids = run_rules(conn, data_dir)
        after = snapshot(conn)
        conn.row_factory = sqlite3.Row
        seed_rows = [dict(r) for r in conn.execute(
            f"SELECT id, source, threat_id, title, collected_at FROM threats "
            f"WHERE id IN ({','.join('?' * len(seed_ids)) or 'NULL'})", seed_ids)]
        summary = {
            "rows": conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0],
            "is_synthetic": conn.execute("SELECT COUNT(*) FROM threats WHERE is_synthetic = 1").fetchone()[0],
            "severity_source": dict(conn.execute(
                "SELECT severity_source, COUNT(*) FROM threats GROUP BY severity_source ORDER BY 2 DESC").fetchall()),
            "published_at": dict(conn.execute(
                "SELECT COALESCE(published_precision, 'none'), COUNT(*) FROM threats GROUP BY 1").fetchall()),
            "canonical_id": conn.execute("SELECT COUNT(*) FROM threats WHERE canonical_id IS NOT NULL").fetchone()[0],
            "duplicate_of": conn.execute("SELECT COUNT(*) FROM threats WHERE duplicate_of IS NOT NULL").fetchone()[0],
            "cvss_score": conn.execute("SELECT COUNT(*) FROM threats WHERE cvss_score IS NOT NULL").fetchone()[0],
        }
    finally:
        conn.close()

    changes = diff(before, after)
    report.update({
        "counts": dict(counts),
        "changed_values": len(changes),
        "rows_touched": len({c["id"] for c in changes}),
        "seed_rows_marked": seed_rows,
        "after": summary,
    })
    if apply:
        log_dir = log_dir or os.path.join(ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log_path = os.path.join(log_dir, f"dq_migration_{datetime.now():%Y%m%d_%H%M%S}.json")
        with open(log_path, "w", encoding="utf-8") as f:
            json.dump({"report": report, "changes": changes}, f, ensure_ascii=False, indent=1, default=str)
        report["log"] = log_path
    else:
        shutil.rmtree(os.path.dirname(target), ignore_errors=True)
    if changes_out:
        with open(changes_out, "w", encoding="utf-8") as f:
            json.dump(changes, f, ensure_ascii=False, indent=1, default=str)
    return report


def print_report(rep):
    print(f"DATA QUALITY MIGRATION - {rep['mode'].upper()} - {rep['db']}")
    if rep["mode"] == "dry-run":
        print("(ran on a temporary copy - the database was NOT modified; use --apply to run it)\n")
    else:
        print(f"Backup: {rep['backup']}\nChange log: {rep['log']}\n")
    print(f"Rows touched: {rep['rows_touched']}  (values changed: {rep['changed_values']})")
    print("Per rule:")
    for k, v in sorted(rep["counts"].items()):
        print(f"  {k:<46} {v}")
    print(f"\nSeed rows marked synthetic ({len(rep['seed_rows_marked'])}):")
    for r in rep["seed_rows_marked"]:
        print(f"  [{r['id']}] {r['source']} {r['threat_id']} - {r['title']} ({r['collected_at'][:10]})")
    a = rep["after"]
    print("\nAfter migration:")
    print(f"  rows {a['rows']} (none deleted), is_synthetic {a['is_synthetic']}")
    print(f"  severity_source: {a['severity_source']}")
    print(f"  published_at by precision: {a['published_at']}")
    print(f"  cvss_score set: {a['cvss_score']}, canonical_id set: {a['canonical_id']}, "
          f"duplicate_of set: {a['duplicate_of']}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Data-quality migration (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--data-dir", default=os.path.join(ROOT, "data"))
    parser.add_argument("--apply", action="store_true",
                        help="modify the database (after an automatic backup)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--changes-out", help="write the per-value change list to this JSON file")
    args = parser.parse_args(argv)
    rep = migrate(args.db, args.data_dir, apply=args.apply, changes_out=args.changes_out)
    if args.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2, default=str))
    else:
        print_report(rep)
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "migrate_data_quality_2026_12", only_with="--apply"))
