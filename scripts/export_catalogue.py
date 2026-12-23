"""
Export a catalogue selection to CSV, in local_exports/ (never in the database).

The selection is given as the query string of GET /v1/threats - the catalogue
page shows the exact command for its current filters:

    python scripts/export_catalogue.py --query "ai_category=LLM01&kev=true"

The rows and the cells are those of the browser download
(GET /v1/threats/export.csv, core/catalogue_export.py): core.stats.list_threats
on a read-only connection, every page, formulas neutralised. The download
stops at core.catalogue_export.EXPORT_MAX_ROWS rows; this script exports any
size. An existing file is never overwritten.

Separator ';' and UTF-8 with BOM by default, for spreadsheets set to French.
"""

import argparse
import os
import sys
from datetime import datetime
from urllib.parse import parse_qs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import stats  # noqa: E402
from core.catalogue_export import safe_cell, selection, write_rows  # noqa: E402,F401
from core.views import INCLUSIONS, view_from_params  # noqa: E402

LIST_PARAMS = ("source", "item_type", "weakness_class", "ai_category", "asi_category", "severity",
               "severity_source", "weakness_confidence", "ai_confidence", "asi_confidence")
SINGLE_PARAMS = ("product", "flag", "kev", "q", "published_from", "published_to")
IGNORED = ("page", "page_size")   # the export always takes every page


def parse_query(query: str):
    """/v1/threats query string -> (view, filters). Unknown parameters are refused."""
    raw = parse_qs((query or "").lstrip("?"), keep_blank_values=False, strict_parsing=False)
    unknown = set(raw) - set(LIST_PARAMS) - set(SINGLE_PARAMS) - set(INCLUSIONS) - set(IGNORED)
    if unknown:
        raise ValueError(f"unknown parameter(s): {', '.join(sorted(unknown))}")
    filters = {k: raw[k] for k in LIST_PARAMS if k in raw}
    for k in SINGLE_PARAMS:
        if k in raw:
            if len(raw[k]) > 1:
                raise ValueError(f"{k} takes one value")
            filters[k] = raw[k][0]
    if "kev" in filters:
        filters["kev"] = "1" if filters["kev"].strip().lower() in ("1", "true", "yes") else "0"
    view = view_from_params({k: raw[k][0] for k in INCLUSIONS if k in raw})
    return view, filters


def unique_path(folder: str, stem: str) -> str:
    path, n = os.path.join(folder, f"{stem}.csv"), 2
    while os.path.exists(path):
        path, n = os.path.join(folder, f"{stem}_{n}.csv"), n + 1
    return path


def export(db_path: str, query: str, out_dir: str, sep: str = ";") -> dict:
    view, filters = parse_query(query)
    conn = stats.connect_ro(db_path)
    try:
        rows, total = selection(conn, view, filters)
    finally:
        conn.close()
    os.makedirs(out_dir, exist_ok=True)
    path = unique_path(out_dir, f"catalogue_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    with open(path, "x", encoding="utf-8-sig", newline="") as f:
        write_rows(f, rows, sep)
    return {"path": path, "rows": len(rows), "view": view.describe(), "filters": filters}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--query", default="", help="query string of GET /v1/threats (the catalogue shows it)")
    ap.add_argument("--db", default=os.path.join(ROOT, "data", "threats.db"))
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "local_exports"))
    ap.add_argument("--sep", default=";", choices=[";", ",", "\t"])
    args = ap.parse_args(argv)
    try:
        rep = export(args.db, args.query, args.out_dir, args.sep)
    except ValueError as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 2
    print(f"{rep['rows']} rows written to {rep['path']}")
    print(f"filters: {rep['filters'] or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
