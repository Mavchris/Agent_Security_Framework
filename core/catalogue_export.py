"""
CSV of a catalogue selection, shared by the browser download
(GET /v1/threats/export.csv) and scripts/export_catalogue.py.

The rows come from core.stats.list_threats, the function the list uses, page
after page: the file holds exactly what the catalogue lists. Cells that a
spreadsheet would read as a formula (starting with =, +, -, @, tab or
carriage return) are prefixed with an apostrophe: titles and descriptions
come from outside sources. Separator ';' and UTF-8 with BOM by default, for
spreadsheets set to French.

The browser download stops at EXPORT_MAX_ROWS rows (it builds the file in
memory, in a request); the script exports any size.
"""

import csv
import io
import json
from typing import Dict, List, Tuple

from core import stats

FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
EXPORT_MAX_ROWS = 2000


class TooManyRows(ValueError):
    def __init__(self, total: int, limit: int):
        super().__init__(f"the selection holds {total} rows, more than the {limit} a download allows: "
                         "narrow the filters, or export it with scripts/export_catalogue.py")
        self.total, self.limit = total, limit


def safe_cell(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, dict)):
        value = "; ".join(map(str, value)) if isinstance(value, list) else json.dumps(value, ensure_ascii=False)
    text = str(value)
    return "'" + text if text.startswith(FORMULA_START) else text


def selection(conn, view, filters, limit=None) -> Tuple[List[Dict], int]:
    """Every row of the selection, page after page, in the catalogue order.
    With a limit, refuses (TooManyRows) before reading when the selection is larger."""
    if limit is not None:
        total = stats.list_threats(conn, view, filters, page=1, page_size=1)["total"]
        if total > limit:
            raise TooManyRows(total, limit)
    page, rows = 1, []
    while True:
        res = stats.list_threats(conn, view, filters, page=page, page_size=stats.PAGE_SIZE_MAX)
        rows += res["items"]
        if not res["has_next"]:
            break
        page += 1
    if len(rows) != res["total"]:
        raise RuntimeError(f"read {len(rows)} rows for a total of {res['total']}: the data changed during the export")
    return rows, res["total"]


def write_rows(f, rows: List[Dict], sep: str = ";") -> None:
    w = csv.writer(f, delimiter=sep)
    w.writerow(stats.LIST_COLUMNS)
    for r in rows:
        w.writerow([safe_cell(r.get(c)) for c in stats.LIST_COLUMNS])


def csv_bytes(rows: List[Dict], sep: str = ";") -> bytes:
    """The file a browser downloads: UTF-8 with BOM, CRLF line ends (csv module)."""
    buf = io.StringIO(newline="")
    write_rows(buf, rows, sep)
    return buf.getvalue().encode("utf-8-sig")
