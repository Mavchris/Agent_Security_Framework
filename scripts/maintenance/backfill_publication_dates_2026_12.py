"""
Fill the missing publication date of EUVD and CIRCL rows (CNVD, FSTEC,
JVN, CERT-FR) collected before the pipeline stored it (Vague D1bis).

Each row is looked up by its own identifier:
    EUVD     https://euvdservices.enisa.europa.eu/api/enisaid?id=<EUVD id>  -> datePublished
    CNVD     https://vulnerability.circl.lu/api/vulnerability/<CNVD id>     -> openTime
    FSTEC    .../vulnerability/BDU:<yyyy-nnnnn>                              -> "Дата публикации" (dd.mm.yyyy)
    JVN      .../vulnerability/<JVNDB id>                                    -> dcterms:issued
    CERT-FR  .../vulnerability/<CERTFR id>                                   -> initial_release_date
(the same publication fields the scrapers use - checked on real records).

DRY-RUN BY DEFAULT: dates are fetched and a report is printed; the
database is not modified. --apply: automatic backup
(data/threats_before_pubdate_backfill_<ts>.bak), then only published_at
(and its precision, 'day') is written, only where it is NULL; change log in
logs/. Nothing deleted, no new column. Idempotent: filled rows are no
longer selected.

TRIAL FIRST: the first --trial rows (default 3, per source) are fetched
before the others and recorded under "trial" in the report and the log;
any error or missing date there stops the run before the full pass and
before any write (the log is still written, with "aborted_after_trial").

Usage (repo root):
    python scripts/maintenance/backfill_publication_dates_2026_12.py [--apply] [--limit N]
"""

import argparse
import json
import os
import re
import sqlite3
import sys
import time
from datetime import datetime

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)

from core.db_backup import backup_db  # noqa: E402
from core.data_quality import published_day  # noqa: E402

SOURCES = ("EUVD", "CNVD", "FSTEC", "JVN", "CERT-FR")
CIRCL_URL = "https://vulnerability.circl.lu/api/vulnerability/{}"
EUVD_URL = "https://euvdservices.enisa.europa.eu/api/enisaid"
HEADERS = {"User-Agent": "AgentSecurityFramework (publication date backfill)", "Accept": "application/json"}


def _first(value):
    return value[0] if isinstance(value, list) and value else value


def _find(obj, key):
    """First value of `key` anywhere in a nested JSON structure."""
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        obj = list(obj.values())
    if isinstance(obj, list):
        for item in obj:
            found = _find(item, key)
            if found is not None:
                return found
    return None


def polite_get(url, get=requests.get, sleep=time.sleep, max_attempts=6, **kwargs):
    """GET that respects the server's rate-limit headers (CIRCL announces
    x-ratelimit-limit: 20, x-ratelimit-remaining, x-ratelimit-reset (epoch)
    and retry-after): on 429 it waits Retry-After (or until the reset)
    and retries; when the quota is nearly used up it waits for the reset
    before going on."""
    for attempt in range(1, max_attempts + 1):
        r = get(url, **kwargs)
        headers = getattr(r, "headers", {}) or {}
        if r.status_code in (429, 502, 503, 504) and attempt < max_attempts:
            wait = _wait_seconds(headers, default=2 ** attempt)
            sleep(wait)
            continue
        remaining = headers.get("x-ratelimit-remaining")
        if remaining is not None and str(remaining).isdigit() and int(remaining) <= 1:
            sleep(_wait_seconds(headers, default=5))
        return r
    return r


def _wait_seconds(headers, default):
    retry_after = headers.get("retry-after")
    reset = headers.get("x-ratelimit-reset")
    candidates = []
    if retry_after and str(retry_after).isdigit():
        candidates.append(int(retry_after))
    if reset and str(reset).isdigit():
        candidates.append(int(reset) - int(time.time()))
    wait = max([c for c in candidates if c > 0], default=default)
    return min(max(wait, 1), 90)


def fetch_date(source, threat_id, get=requests.get):
    """Raw publication date string for one row, or None."""
    if source == "EUVD":
        r = polite_get(EUVD_URL, get=get, params={"id": threat_id}, headers=HEADERS, timeout=20)
        r.raise_for_status()
        raw = r.json().get("datePublished")
        if raw:
            try:
                return datetime.strptime(raw, "%b %d, %Y, %I:%M:%S %p").strftime("%Y-%m-%d")
            except ValueError:
                return None
        return None
    api_id = threat_id.replace("BDU-", "BDU:", 1) if source == "FSTEC" else threat_id
    r = polite_get(CIRCL_URL.format(api_id), get=get, headers=HEADERS, timeout=20)
    r.raise_for_status()
    data = _first(r.json())
    if source == "CNVD":
        return _find(data, "openTime")
    if source == "FSTEC":
        raw = _find(data, "Дата публикации") or ""
        m = re.match(r"^(\d{2})\.(\d{2})\.(\d{4})$", raw)
        return f"{m.group(3)}-{m.group(2)}-{m.group(1)}" if m else None
    if source == "JVN":
        return _find(data, "dcterms:issued")
    if source == "CERT-FR":
        return _find(data, "initial_release_date")
    return None


def _fetch_row(rid, source, tid, get):
    try:
        raw = fetch_date(source, tid, get=get)
        day, precision = published_day(raw)
        return {"id": rid, "source": source, "threat_id": tid, "raw": raw, "published_at": day,
                "published_precision": precision, "status": "filled" if day else "no_date"}
    except Exception as e:  # report, never stop the batch
        return {"id": rid, "source": source, "threat_id": tid,
                "status": "error", "error": f"{type(e).__name__}: {e}"}


def _write_log(report, log_dir, stamp):
    log_dir = log_dir or os.path.join(ROOT, "logs")
    os.makedirs(log_dir, exist_ok=True)
    log = os.path.join(log_dir, f"pubdate_backfill_{stamp}.json")
    with open(log, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=1)
    return log


def backfill(db_path, apply=False, limit=None, get=requests.get, pause=1.0, log_dir=None, trial=3):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    rows = conn.execute(
        f"SELECT id, source, threat_id FROM threats WHERE published_at IS NULL "
        f"AND source IN ({','.join('?' * len(SOURCES))}) ORDER BY source, id", SOURCES).fetchall()
    conn.close()
    if limit:
        rows = rows[:limit]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    # Trial: the first `trial` rows of each source, before anything else.
    trial_rows, per_source = [], {}
    for row in rows:
        per_source[row[1]] = per_source.get(row[1], 0) + 1
        if per_source[row[1]] <= trial:
            trial_rows.append(row)
    results = []
    for rid, source, tid in trial_rows:
        results.append(_fetch_row(rid, source, tid, get))
        if pause:
            time.sleep(pause)
    trial_report = [dict(r) for r in results]
    if any(r["status"] != "filled" for r in trial_report):
        report = {"db": db_path, "mode": "apply" if apply else "dry-run", "status": "aborted_after_trial",
                  "selected": len(rows), "trial": trial_report, "by_source": {}, "results": []}
        report["log"] = _write_log(report, log_dir, stamp)
        return report
    trial_ids = {r[0] for r in trial_rows}
    for rid, source, tid in rows:
        if rid in trial_ids:
            continue
        results.append(_fetch_row(rid, source, tid, get))
        if pause:
            time.sleep(pause)

    by_source = {}
    for r in results:
        s = by_source.setdefault(r["source"], {"selected": 0, "filled": 0, "no_date": 0, "error": 0})
        s["selected"] += 1
        s[r["status"]] += 1
    report = {"db": db_path, "mode": "apply" if apply else "dry-run", "status": "complete",
              "selected": len(results), "trial": trial_report, "by_source": by_source, "results": results}
    filled = [r for r in results if r["status"] == "filled"]
    if apply and filled:
        backup = os.path.join(os.path.dirname(db_path), f"threats_before_pubdate_backfill_{stamp}.bak")
        backup = backup_db(db_path, backup)
        conn = sqlite3.connect(db_path)
        for r in filled:
            conn.execute("UPDATE threats SET published_at = ?, published_precision = ? "
                         "WHERE id = ? AND published_at IS NULL",
                         (r["published_at"], r["published_precision"], r["id"]))
        conn.commit()
        conn.close()
        report["backup"] = backup
        report["log"] = _write_log(report, log_dir, stamp)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Backfill EUVD / CIRCL publication dates (dry run by default)")
    parser.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--trial", type=int, default=3, help="rows per source fetched first (default 3)")
    parser.add_argument("--changes-out")
    args = parser.parse_args(argv)
    rep = backfill(args.db, apply=args.apply, limit=args.limit, trial=args.trial)
    print(f"PUBLICATION DATE BACKFILL - {rep['mode'].upper()} - {rep['db']}")
    print(f"Trial ({len(rep['trial'])} rows): " + ", ".join(
        f"{r['threat_id']}={r.get('published_at') or r['status']}" for r in rep["trial"]))
    if rep["status"] == "aborted_after_trial":
        print(f"ABORTED after the trial - nothing written. Log: {rep['log']}")
        return 1
    if rep.get("backup"):
        print(f"Backup: {rep['backup']}\nChange log: {rep['log']}")
    print(f"Selected {rep['selected']} rows without published_at")
    for src, s in rep["by_source"].items():
        print(f"  {src:<8} selected {s['selected']:>3}  filled {s['filled']:>3}  no date {s['no_date']:>3}  errors {s['error']:>3}")
    for r in rep["results"]:
        if r["status"] != "filled":
            print(f"  ! {r['source']} {r['threat_id']}: {r['status']} {r.get('error', '')} {r.get('raw', '')}")
    if args.changes_out:
        with open(args.changes_out, "w", encoding="utf-8") as f:
            json.dump([r for r in rep["results"] if r["status"] == "filled"], f, ensure_ascii=False, indent=1)
    return 0


if __name__ == "__main__":
    import os as _os, sys as _sys  # noqa: E401 - shared write lock (core.write_lock)
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))))
    from core.write_lock import EXIT_LOCKED, locked_main  # noqa: E402
    _sys.exit(locked_main(main, "backfill_publication_dates_2026_12", only_with="--apply"))
