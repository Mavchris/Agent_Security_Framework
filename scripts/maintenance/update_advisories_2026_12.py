"""
Vague E step 2: bring stored advisories up to date from fresh source records.

    python scripts/maintenance/update_advisories_2026_12.py            # dry run
    python scripts/maintenance/update_advisories_2026_12.py --apply    # writes (with approval only)

Fresh records: the cache of reload_affected_ranges_2026_12.py
(data/range_cache/nvd.jsonl, osv.jsonl), fetched once for both steps. NVD
rows are compared with the NVD record of their CVE, OSV rows (GHSA, PYSEC,
GO) with their OSV record (core.advisory_updates: CVSS, CWE, status,
modification time; reclassification when the CWE changes, never a manual
row; nothing erased by an empty value, nothing deleted).

A rejected CVE given as an alias of a GHSA / OSV row: its reason is read
(the CVE records of rejected CVEs are fetched again when the cache holds no
reason - network, read-only for the database; --no-fetch skips it). A
reason that names another CVE replaces the alias (canonical_id recomputed,
duplicates linked again); otherwise the row is marked cve_alias_rejected.
A row whose reason could not be read is left as is and listed.

Dry run: changes computed on a copy held in memory, counted by field and
status, JSON report in logs/. --apply, under the write lock: backup
(core.db_backup), the two advisory columns, a small trial (--trial rows,
spread over the table, their changes in the log, its own second pass), then
the full pass, a before/after log, and a second pass that must find 0
changes.
"""

import argparse
import json
import os
import sqlite3
import sys
import time
from collections import Counter
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core import advisory_updates as A  # noqa: E402
from core.data_quality import link_duplicates  # noqa: E402
from core.db_backup import backup_db  # noqa: E402
from core.write_lock import locked_main  # noqa: E402

DEFAULT_DB = os.path.join(ROOT, "data", "threats.db")
CACHE_DIR = os.path.join(ROOT, "data", "range_cache")


def _cache(cache_dir, kind):
    path = os.path.join(cache_dir, f"{kind}.jsonl")
    out = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    e = json.loads(line)
                    if e.get("record"):
                        out[e["id"]] = e["record"]
    return out


def rejected_records(cache_dir) -> dict:
    """{CVE id: its cached CVE record} for every CVE rejected at NVD or by the CVE Program."""
    nvd, cna = _cache(cache_dir, "nvd"), _cache(cache_dir, "cna")
    ids = {c for c, r in nvd.items() if (r.get("vulnStatus") or "").lower() == "rejected"}
    ids |= {c for c, r in cna.items() if A.is_rejected_cna(r)}
    return {c: cna.get(c) or {"cveMetadata": {"cveId": c, "state": "REJECTED"}, "containers": {"cna": {}}}
            for c in ids}


def refresh_rejection_reasons(cache_dir, get, sleep=time.sleep) -> dict:
    """Network, read-only for the database: the CVE records of rejected CVEs
    cached before the reasons were kept are fetched again (appended to
    cna.jsonl, the last line of an id wins). -> {"fetched", "errors"}."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "reload_affected_ranges_2026_12", os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                       "reload_affected_ranges_2026_12.py"))
    R = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(R)
    CNA_URL, Cache, _trim_cna = R.CNA_URL, R.Cache, R._trim_cna
    todo = sorted(c for c, r in rejected_records(cache_dir).items() if A.rejection_reasons(r) is None)
    stats = Counter()
    cache = Cache(cache_dir, "cna")
    try:
        for cve in todo:
            try:
                resp = get(CNA_URL.format(cve), timeout=30)
                resp.raise_for_status()
                cache.put(cve, _trim_cna(resp.json()))
                stats["fetched"] += 1
            except Exception:  # noqa: BLE001 - counted; the row keeps its alias and is retried next time
                stats["errors"] += 1
            sleep(0.3)
    finally:
        cache.close()
    return dict(stats)


def update(conn, cache_dir, only=None) -> dict:
    """Apply every change on conn (caller commits or rolls back).
    only: a set of threat_ids (the small trial), None = every row."""
    A.ensure_advisory_columns(conn)
    nvd, osv = _cache(cache_dir, "nvd"), _cache(cache_dir, "osv")
    rejected = rejected_records(cache_dir)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM threats WHERE COALESCE(is_synthetic, 0) = 0 AND item_type = 'vulnerability' "
        "AND source IN ('NVD', 'GHSA', 'OSV') ORDER BY threat_id")]
    conn.row_factory = None
    log, fields, statuses, checked, aliases = [], Counter(), Counter(), 0, Counter()
    unknown_reason = []
    for row in rows:
        if only is not None and row["threat_id"] not in only:
            continue
        if row["source"] == "NVD":
            rec = nvd.get(row["threat_id"][4:]) if row["threat_id"].startswith("NVD-") else None
            fresh = A.fresh_from_nvd(rec) if rec else None
            alias_diff = {}
        else:
            rec = osv.get(row["threat_id"])
            fresh = A.fresh_from_osv(rec) if rec else None
            alias_diff = A.rejected_alias_changes(row, rejected)
            hit = [a for a in A.parse_aliases(row.get("cve_aliases")) if a in rejected]
            if hit and not alias_diff and any(A.rejection_reasons(rejected[a]) is None for a in hit):
                unknown_reason.append(row["threat_id"])
        if fresh is None and not alias_diff:
            continue
        checked += 1
        diff = {**(A.changes(row, fresh) if fresh else {}), **alias_diff}
        entry = A.apply(conn, row, diff)
        if entry:
            log.append(entry)
            fields.update(diff.keys())
            if "advisory_status" in diff and diff["advisory_status"][1] in A.EXCLUDED_STATUSES:
                statuses[diff["advisory_status"][1]] += 1
            if "cve_aliases" in alias_diff:
                aliases["alias_replaced"] += 1
            if "record_flags" in alias_diff:
                aliases["marked_cve_alias_rejected"] += 1
    relinked = None
    if any("canonical_id" in e["changes"] for e in log):
        relinked = link_duplicates(conn)
    reclassified = sum(1 for e in log if e.get("reclassified"))
    return {"rows_checked": checked, "rows_changed": len(log), "by_field": dict(fields),
            "newly_excluded": dict(statuses), "reclassified": reclassified, "rejected_aliases": dict(aliases),
            "rejected_alias_reason_unknown": unknown_reason, "duplicates_relinked": relinked, "log": log}


def run(db, apply=False, cache_dir=CACHE_DIR, log_dir=None, trial=20):
    """Dry run on a copy held in memory; --apply: backup, a small trial
    (its rows and changes in the log), the full pass, a second pass at 0."""
    log_dir = log_dir or os.path.join(ROOT, "logs")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report = {"db": db, "apply": apply, "at": datetime.now().isoformat(timespec="seconds")}
    if not apply:
        mem = sqlite3.connect(":memory:")
        src = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro", uri=True)
        src.backup(mem)
        src.close()
        report.update(update(mem, cache_dir))
        report["second_pass_changes"] = update(mem, cache_dir)["rows_changed"]
        mem.close()
    else:
        report["backup"] = backup_db(db, os.path.join(os.path.dirname(os.path.abspath(db)),
                                                      f"threats_before_advisories_{stamp}.bak"))
        conn = sqlite3.connect(db)
        try:
            ids = [r[0] for r in conn.execute(
                "SELECT threat_id FROM threats WHERE COALESCE(is_synthetic, 0) = 0 AND item_type = 'vulnerability' "
                "AND source IN ('NVD', 'GHSA', 'OSV') ORDER BY threat_id")]
            sample = set(ids[:: max(1, len(ids) // trial)][:trial]) if trial else set()
            t = update(conn, cache_dir, only=sample)
            conn.commit()
            report["trial"] = {"rows": sorted(sample), "rows_changed": t["rows_changed"], "by_field": t["by_field"],
                               "log": t["log"],
                               "second_pass_changes": update(conn, cache_dir, only=sample)["rows_changed"]}
            conn.commit()
            report.update(update(conn, cache_dir))
            conn.commit()
            report["second_pass_changes"] = update(conn, cache_dir)["rows_changed"]
            conn.commit()
            report["integrity_check"] = conn.execute("PRAGMA quick_check").fetchone()[0]
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()
    os.makedirs(log_dir, exist_ok=True)
    path = os.path.join(log_dir, f"advisories_{'apply' if apply else 'dryrun'}_{stamp}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    report["log_path"] = path
    return report


def main() -> int:
    p = argparse.ArgumentParser(description="Update stored advisories (dry run by default)")
    p.add_argument("--db", default=DEFAULT_DB)
    p.add_argument("--apply", action="store_true")
    p.add_argument("--trial", type=int, default=20, help="rows of the small trial before the full pass (--apply)")
    p.add_argument("--no-fetch", action="store_true",
                   help="do not fetch the reasons of rejected CVEs missing from the cache")
    a = p.parse_args()
    if not a.no_fetch:
        import requests
        print(f"rejection reasons fetched: {refresh_rejection_reasons(CACHE_DIR, requests.get)}")
    r = run(a.db, apply=a.apply, trial=a.trial)
    if a.apply:
        print(f"TRIAL: {len(r['trial']['rows'])} rows, {r['trial']['rows_changed']} changed, "
              f"second pass {r['trial']['second_pass_changes']}")
    print(f"{'APPLY' if a.apply else 'DRY RUN'}: {r['rows_checked']} rows compared, {r['rows_changed']} changed, "
          f"reclassified {r['reclassified']}")
    print(f"   by field: {r['by_field']}")
    print(f"   newly rejected / withdrawn: {r['newly_excluded']}")
    print(f"   rejected CVE aliases: {r['rejected_aliases']}, reason unknown: {r['rejected_alias_reason_unknown']}")
    print(f"   duplicates relinked: {r['duplicates_relinked']}")
    print(f"   second pass: {r['second_pass_changes']} changes")
    print(f"   log: {r['log_path']}")
    return 0 if r["second_pass_changes"] == 0 else 1


if __name__ == "__main__":
    sys.exit(locked_main(main, "update_advisories", only_with="--apply"))
