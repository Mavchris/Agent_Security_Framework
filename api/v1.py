"""
/v1 - read-only routes for the dashboards (Vague D1 part 5).

Every figure comes from core.stats, the functions scripts/audit_counts.py
prints (one source of truth); every list and count goes through the default
view (core.views: real, relevant, unique, active source) unless an
include_* parameter lifts an exclusion - the answer then says so in "view".

The database is opened read-only (SQLite mode=ro): these routes cannot
write. No API key: meant for local use only - the server listens on
127.0.0.1 by default (api/app.py, ASIF_API_HOST); any network exposure
needs authentication and rate limiting first (SECURITY.md).
"""

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response

from core import catalogue_export, paths, scan_report, stats
from core.agent_rules import ASI_DEFINITIONS, ASI_NAMES
from core.data_quality import RECORD_FLAGS
from core.taxonomy import axis_reference
from core.views import View, default_view

router = APIRouter(prefix="/v1", tags=["v1 (read only)"])


def view_params(include_synthetic: bool = Query(False, description="also count synthetic placeholder rows"),
                include_duplicates: bool = Query(False, description="also count rows linked as duplicates"),
                include_non_relevant: bool = Query(False, description="also count rows not relevant to AI security"),
                include_disabled_sources: bool = Query(False, description="also count rows of disabled sources"),
                include_withdrawn: bool = Query(False, description="also count advisories rejected or withdrawn "
                                                                   "at their source"),
                ) -> View:
    return default_view(include_synthetic=include_synthetic, include_duplicates=include_duplicates,
                        include_non_relevant=include_non_relevant, include_disabled_sources=include_disabled_sources,
                        include_withdrawn=include_withdrawn)


def ro_conn():
    conn = stats.connect_ro(paths.THREATS_DB)
    try:
        yield conn
    finally:
        conn.close()


@router.get("/view")
def get_view(view: View = Depends(view_params)):
    """What the current view includes and excludes (for the banner)."""
    return view.describe()


@router.get("/overview")
def get_overview(view: View = Depends(view_params), conn=Depends(ro_conn)):
    """Tiles, breakdown by source and by item type, vulnerabilities by month of publication."""
    return stats.overview(conn, view)


@router.get("/axes")
def get_axes(view: View = Depends(view_params), conn=Depends(ro_conn),
             item_type: Optional[str] = None,
             weakness_confidence: List[str] = Query([]), ai_confidence: List[str] = Query([]),
             asi_confidence: List[str] = Query([])):
    """The three classification axes: categories, out-of-category values, confidence."""
    conf = {"weakness": weakness_confidence, "ai": ai_confidence, "asi": asi_confidence}
    return stats.axes(conn, view, item_type=item_type, confidence={k: v for k, v in conf.items() if v})


@router.get("/crosstab")
def get_crosstab(view: View = Depends(view_params), conn=Depends(ro_conn),
                 item_type: Optional[str] = Query("vulnerability")):
    """weakness_class x ai_category."""
    return stats.crosstab(conn, view, item_type=item_type or None)


@router.get("/products")
def get_products(view: View = Depends(view_params), conn=Depends(ro_conn),
                 exclude: List[str] = Query([], max_length=200,
                                            description="product keys left out of every figure"),
                 top: int = Query(20, ge=1, le=200),
                 product: Optional[str] = Query(None, max_length=200,
                                                description="one product key returned in full as 'focus'")):
    """Vulnerabilities by product key (config/product_aliases.json): distinct
    products, share of the first, top products with their raw names."""
    if len(exclude) > 50:
        raise HTTPException(status_code=422, detail="at most 50 excluded products")
    return stats.products(conn, view, exclude=exclude, top=top, focus=product)


@router.get("/severity")
def get_severity(view: View = Depends(view_params), conn=Depends(ro_conn)):
    """Vulnerabilities by severity and severity source; KEV. No average."""
    return stats.severity(conn, view)


def threat_filters(source: List[str] = Query([]), item_type: List[str] = Query([]),
                   weakness_class: List[str] = Query([]), ai_category: List[str] = Query([]),
                   asi_category: List[str] = Query([]), severity: List[str] = Query([]),
                   severity_source: List[str] = Query([]), weakness_confidence: List[str] = Query([]),
                   ai_confidence: List[str] = Query([]), asi_confidence: List[str] = Query([]),
                   product: Optional[str] = None, flag: Optional[str] = None, kev: Optional[bool] = None,
                   q: Optional[str] = Query(None, max_length=200),
                   published_from: Optional[str] = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$",
                                                         description="first day included, YYYY-MM-DD"),
                   published_to: Optional[str] = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$",
                                                       description="last day included, YYYY-MM-DD")) -> dict:
    """The catalogue filters, shared by the list and its CSV export."""
    if flag is not None and flag not in RECORD_FLAGS:
        raise HTTPException(status_code=422, detail=f"unknown flag; one of {list(RECORD_FLAGS)}")
    return {"source": source, "item_type": item_type, "weakness_class": weakness_class,
            "ai_category": ai_category, "asi_category": asi_category, "severity": severity,
            "severity_source": severity_source, "weakness_confidence": weakness_confidence,
            "ai_confidence": ai_confidence, "asi_confidence": asi_confidence, "product": product,
            "flag": flag, "kev": None if kev is None else ("1" if kev else "0"), "q": q,
            "published_from": published_from, "published_to": published_to}


@router.get("/threats")
def get_threats(view: View = Depends(view_params), conn=Depends(ro_conn), filters: dict = Depends(threat_filters),
                page: int = Query(1, ge=1, le=100000),
                page_size: int = Query(50, ge=1, le=stats.PAGE_SIZE_MAX)):
    """Catalogue: filtered list, one page at a time (server side). The response
    gives total, page, page_size, pages, returned, has_previous, has_next and
    truncated (true when this page does not hold every matching row)."""
    return stats.list_threats(conn, view, filters, page=page, page_size=page_size)


# Declared before /threats/{threat_id}, which would read "export.csv" as an id.
@router.get("/threats/export.csv", response_class=Response,
            responses={200: {"content": {"text/csv": {}}}, 413: {"description": "selection too large"}})
def export_threats(view: View = Depends(view_params), conn=Depends(ro_conn), filters: dict = Depends(threat_filters)):
    """The selection of the list (same parameters, every page) as a CSV file to
    download: separator ';', UTF-8 with BOM, cells that a spreadsheet would read
    as a formula prefixed with an apostrophe. At most
    core.catalogue_export.EXPORT_MAX_ROWS rows (413 beyond: narrow the filters,
    or use scripts/export_catalogue.py, which exports any size)."""
    try:
        rows, _ = catalogue_export.selection(conn, view, filters, limit=catalogue_export.EXPORT_MAX_ROWS)
    except catalogue_export.TooManyRows as e:
        raise HTTPException(status_code=413, detail=str(e))
    name = f"catalogue_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(content=catalogue_export.csv_bytes(rows), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


@router.get("/threats/{threat_id}")
def get_threat(threat_id: str, conn=Depends(ro_conn)):
    """One record, readable even when the default view excludes it
    (excluded_by says why), with its linked duplicates."""
    row = stats.get_threat(conn, threat_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Threat not found")
    return row


@router.get("/method")
def get_method(view: View = Depends(view_params), conn=Depends(ro_conn)):
    """Méthode et sources: sources by status with their figures, the published measure, the changes made
    after it, the rule-drift counter (cached per state of the database), the known limits."""
    return stats.method(conn, paths.THREATS_DB, view)


@router.get("/axis-reference")
def get_axis_reference():
    """The standard each axis follows: official names, links, licence; the CWE entries of each weakness family.
    Static (code and config/cwe_weakness_map.json), never the database."""
    return axis_reference()


@router.get("/asi-categories")
def get_asi_categories():
    """OWASP Top 10 for Agentic Applications 2026: ids, official names, our own short definitions."""
    return {"source": "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
            "license": "CC BY-SA 4.0 (OWASP GenAI Security Project)",
            "categories": [{"id": k, "name": ASI_NAMES[k], "definition": ASI_DEFINITIONS[k]} for k in ASI_NAMES]}


@router.get("/scans")
def get_scans(conn=Depends(ro_conn)):
    """Agent scans with a report (command line, scripts/scanner.py), newest first. The figures leave out
    the scripted test agents; scans older than the report format are counted, not shown."""
    return scan_report.list_reports(conn)


@router.get("/scans/{scan_id}")
def get_scan_report(scan_id: int, conn=Depends(ro_conn)):
    """One scan report: fix first, behaviour, to verify, coverage (core/scan_report.py)."""
    rep = scan_report.get_report(conn, scan_id)
    if rep is None:
        raise HTTPException(status_code=404, detail="Scan report not found")
    return rep


@router.get("/scans/{scan_id}/report.html", response_class=Response)
def get_scan_report_html(scan_id: int, conn=Depends(ro_conn)):
    """The same report as a self-contained HTML file (export)."""
    rep = scan_report.get_report(conn, scan_id)
    if rep is None:
        raise HTTPException(status_code=404, detail="Scan report not found")
    return Response(scan_report.to_html(rep), media_type="text/html; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="rapport_scan_{scan_id}.html"',
                             "Cache-Control": "no-store"})
