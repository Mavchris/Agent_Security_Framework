"""
FastAPI REST API for Agent Security Intelligence Framework
Exposes threat data from SQLite database
"""

import logging
import os

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, Field
import sqlite3
from typing import Any, Dict, List, Literal, Optional
from datetime import datetime
from core.paths import THREATS_DB

logger = logging.getLogger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="Agent Security Intelligence API",
    description="REST API for threat intelligence on AI agents",
    version="1.0.0"
)

# CORS: no permissive "*" default. This API has no auth (see SECURITY.md)
# and is designed for local/trusted-network use only, so the default is
# to allow no cross-origin requests at all. Set CORS_ALLOWED_ORIGINS (comma-
# separated) before any deployment where a browser-based client on a
# different origin needs to call this API - review SECURITY.md first.
_cors_origins = [o.strip() for o in os.getenv('CORS_ALLOWED_ORIGINS', '').split(',') if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# Read-only routes of the dashboards (Vague D1 part 5): default view, figures
# from core.stats (the functions scripts/audit_counts.py prints).
from api.v1 import router as v1_router  # noqa: E402
from api.v1 import view_params  # noqa: E402
from core.views import View, exclusion_reasons  # noqa: E402

# Legacy fields kept in the old routes for compatibility (step 8 of Vague D1
# part 5): threat_type is the old keyword classification, replaced by the
# three axes (weakness_class, ai_category, asi_category, each with its
# confidence). Not used by the dashboards.
LEGACY_FIELDS = {"threat_type": "legacy keyword classification, kept for compatibility; use weakness_class, "
                                "ai_category and asi_category (GET /v1/axes)"}

app.include_router(v1_router)


@app.middleware("http")
async def v1_security_headers(request: Request, call_next):
    """JSON-only routes: no sniffing, nothing to embed or run."""
    response = await call_next(request)
    if request.url.path.startswith("/v1"):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Log the real exception server-side; never leak str(e) to the client
    (can expose file paths, SQL structure, etc - see SECURITY.md)."""
    logger.error("Unhandled exception on %s %s", request.method, request.url.path, exc_info=exc)
    return JSONResponse(status_code=500, content={"error": "Internal server error", "status": "error"})


# Database path
DB_PATH = THREATS_DB


def get_db_connection():
    """Get SQLite database connection"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.get("/")
async def root():
    """Root endpoint - API info"""
    return {
        "name": "Agent Security Intelligence API",
        "version": "1.0.0",
        "endpoints": {
            "/threats": "Get all threats with filtering",
            "/stats": "Get statistics",
            "/threats/{threat_id}": "Get specific threat",
            "/agents": "List registered agents (requires X-API-Key)",
            "/health": "Health check",
            "/v1/...": "Read-only dashboard routes (default view; see /docs)"
        }
    }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute('SELECT COUNT(*) FROM threats')
        count = cursor.fetchone()[0]
        conn.close()
        
        return {
            "status": "healthy",
            "database": "connected",
            "threats_count": count
        }
    except Exception as e:
        # Kept as a local try/except rather than the global handler: a
        # health check reporting itself unhealthy is a normal 200
        # response for monitoring tools, not a 500 server error.
        logger.error("Health check failed", exc_info=e)
        return {
            "status": "unhealthy",
            "error": "Internal server error"
        }


@app.get("/threats")
async def get_threats(
    threat_type: Optional[str] = Query(None, description="Filter by the legacy threat type (see LEGACY_FIELDS)"),
    source: Optional[str] = Query(None, description="Filter by source (NVD, GHSA, EUVD...)"),
    item_type: Optional[str] = Query(None, description="Filter by item type (vulnerability, technique...)"),
    limit: int = Query(100, ge=1, le=1000, description="Limit results"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
    view: View = Depends(view_params),
):
    """
    Threats of the default view (real, relevant, unique, active sources),
    newest first; the include_* parameters widen it, like the /v1 routes.
    Every column is returned, the three axes, their confidence, product,
    KEV and item_type included; threat_type is a legacy field.

    Query Parameters:
    - threat_type: legacy threat type (see GET /threat-types)
    - source, item_type: exact value
    - limit: Number of results (default: 100, max: 1000)
    - offset: Pagination offset (default: 0)
    """
    conn = get_db_connection()
    cursor = conn.cursor()

    where = [view.where]
    params = []
    for column, value in (("threat_type", threat_type), ("source", source), ("item_type", item_type)):
        if value:
            where.append(f"{column} = ?")
            params.append(value)
    clause = " AND ".join(f"({w})" for w in where)

    cursor.execute(f"SELECT * FROM threats WHERE {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                   params + [limit, offset])
    threats = cursor.fetchall()
    cursor.execute(f"SELECT COUNT(*) FROM threats WHERE {clause}", params)
    total = cursor.fetchone()[0]
    conn.close()

    return {
        "view": view.describe(),
        "legacy_fields": LEGACY_FIELDS,
        "total": total,
        "limit": limit,
        "offset": offset,
        "count": len(threats),
        "threats": [dict(threat) for threat in threats],
    }


@app.get("/threats/{threat_id}")
async def get_threat(threat_id: str):
    """Get specific threat by ID"""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute('SELECT * FROM threats WHERE threat_id = ?', (threat_id,))
    threat = cursor.fetchone()

    conn.close()

    if threat:
        # A record opened by its id stays readable when the default view leaves it out; it says why.
        row = dict(threat)
        reasons = exclusion_reasons(row)
        return {**row, "in_default_view": not reasons, "excluded_because": reasons,
                "legacy_fields": LEGACY_FIELDS}
    else:
        return JSONResponse(
            status_code=404,
            content={
                "error": f"Threat {threat_id} not found",
                "status": "not_found"
            }
        )


@app.get("/stats")
async def get_stats(view: View = Depends(view_params)):
    """Counts over the default view (the include_* parameters widen it):
    total, by source, by item type, and by the legacy threat type. Item types
    are counted apart, never added up as one kind of threat; the figures of
    the dashboards are in GET /v1/overview and GET /v1/axes."""
    conn = get_db_connection()
    cursor = conn.cursor()
    w = view.where

    cursor.execute(f"SELECT COUNT(*) FROM threats WHERE {w}")
    total = cursor.fetchone()[0]

    def group(column):
        cursor.execute(f"SELECT {column}, COUNT(*) AS count FROM threats WHERE {w} "
                       f"GROUP BY {column} ORDER BY count DESC")
        return {row[0]: row[1] for row in cursor.fetchall()}

    by_type = group("threat_type")
    by_source = group("source")
    by_item_type = group("item_type")

    cursor.execute(f"SELECT MIN(collected_at), MAX(collected_at) FROM threats WHERE {w}")
    min_date, max_date = cursor.fetchone()

    conn.close()

    return {
        "view": view.describe(),
        "legacy_fields": LEGACY_FIELDS,
        "total_threats": total,
        "by_item_type": by_item_type,
        "by_threat_type": by_type,
        "by_source": by_source,
        "date_range": {
            "earliest": min_date,
            "latest": max_date
        }
    }


@app.get("/threat-types")
async def get_threat_types():
    """Get list of available threat types - the classifier's own taxonomy
    (core.classifier.ImprovedThreatClassifier.categories), not a separately
    maintained list, so this can't drift from what /stats.by_threat_type
    actually reports."""
    return {
        "threat_types": _classifier.categories,
        "legacy": True,
        "note": LEGACY_FIELDS["threat_type"],
    }


@app.get("/sources")
async def get_sources(view: View = Depends(view_params)):
    """Sources that have rows in the default view (the include_* parameters widen it)."""
    conn = get_db_connection()
    cursor = conn.cursor()

    cursor.execute(f"SELECT DISTINCT source FROM threats WHERE {view.where} ORDER BY source")
    sources = [row[0] for row in cursor.fetchall()]

    conn.close()

    return {
        "view": view.describe(),
        "sources": sources
    }

# ============================================
# MONITORING ENDPOINTS
# ============================================

import sys

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from monitoring.agent_monitor import AgentMonitor
from core.auth import verify_key
from core.classifier import ImprovedThreatClassifier
from core.rate_limit import check_rate_limit

_classifier = ImprovedThreatClassifier()

# One AgentMonitor per agent name, so monitoring multiple agents at once
# doesn't overwrite each other's in-memory logs/alerts (used to be a single
# global instance, reassigned on every agent_name switch - see ROADMAP).
monitor_instances: Dict[str, AgentMonitor] = {}


def _get_or_create_monitor(agent_name: str) -> AgentMonitor:
    if agent_name not in monitor_instances:
        monitor_instances[agent_name] = AgentMonitor(agent_name=agent_name)
    return monitor_instances[agent_name]


# The threat catalog endpoints above stay open (public data - NVD, GitHub,
# etc). Everything under /monitoring/* deals with real production agent
# activity (see SECURITY.md) and requires a named API key, sent as
# X-API-Key. auto_error=False so a missing header reaches require_api_key
# as None and gets the same generic 401 as an invalid one, rather than
# FastAPI's own not-quite-matching default error shape.
_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def require_api_key(api_key: Optional[str] = Depends(_api_key_header)) -> str:
    """FastAPI dependency: resolves to the requesting key's label if valid
    and active, otherwise raises 401. Never echoes the candidate key or
    any lookup detail back to the client (see the generic-error convention
    used by unhandled_exception_handler above) - the real reason (absent,
    unknown, or deactivated) is only in this server-side log line."""
    label = verify_key(api_key)
    if label is None:
        logger.warning("Rejected request with missing or invalid API key")
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    return label


def rate_limited(category: str):
    """Returns a FastAPI dependency that authenticates via require_api_key
    (so an absent/invalid/expired key is rejected with 401 before ever
    reaching the limiter - it never counts toward any label's quota) and
    then enforces the per-key, per-category limit from core/rate_limit.py.
    See SECURITY.md for the category thresholds and why log_request is
    unlimited by default."""
    def _dependency(key_label: str = Depends(require_api_key)) -> str:
        check_rate_limit(key_label, category)
        return key_label
    return _dependency


class LogRequestBody(BaseModel):
    """Request body for POST /monitoring/log-request"""
    agent_name: str
    prompt: str
    response: str
    user_id: Optional[str] = None
    session_id: Optional[str] = None


@app.post("/monitoring/log-request")
async def log_request(body: LogRequestBody, key_label: str = Depends(rate_limited("log_request"))):
    """
    Log a request for monitoring. Requires a valid X-API-Key header.

    POST /monitoring/log-request
    {
        "agent_name": "MyAgent",
        "prompt": "user input",
        "response": "agent response",
        "user_id": "user123",
        "session_id": "session456"
    }
    """

    monitor_instance = _get_or_create_monitor(body.agent_name)

    # Log the request
    log_entry = monitor_instance.log_request(
        prompt=body.prompt,
        response=body.response,
        user_id=body.user_id,
        session_id=body.session_id,
        created_by_key_label=key_label,
    )

    return {
        "status": "logged",
        "agent_name": body.agent_name,
        "alert_triggered": log_entry['alert_triggered'],
        "risk_level": log_entry['risk_level'],
        "detected_threats": len(log_entry['detected_threats'])
    }


@app.get("/monitoring/stats/{agent_name}")
async def get_monitoring_stats(agent_name: str, _: str = Depends(rate_limited("read"))):
    """
    Get monitoring statistics for an agent. Requires a valid X-API-Key header.

    GET /monitoring/stats/MyAgent
    """

    monitor_instance = _get_or_create_monitor(agent_name)

    stats = monitor_instance.get_statistics()

    return {
        "agent_name": agent_name,
        "statistics": stats,
        "status": "success"
    }


@app.get("/monitoring/alerts/{agent_name}")
async def get_monitoring_alerts(
    agent_name: str,
    limit: int = Query(10, ge=1, le=100),
    _: str = Depends(rate_limited("read")),
):
    """
    Get recent alerts for an agent. Requires a valid X-API-Key header.

    GET /monitoring/alerts/MyAgent?limit=5
    """

    monitor_instance = _get_or_create_monitor(agent_name)

    alerts = monitor_instance.get_alerts(limit=limit)

    return {
        "agent_name": agent_name,
        "total_alerts": monitor_instance.get_statistics()['total_alerts'],
        "recent_alerts": alerts,
        "status": "success"
    }


@app.get("/monitoring/health/{agent_name}")
async def get_agent_health(agent_name: str, _: str = Depends(rate_limited("read"))):
    """
    Get health status of monitored agent. Requires a valid X-API-Key header.

    GET /monitoring/health/MyAgent
    """

    monitor_instance = _get_or_create_monitor(agent_name)

    stats = monitor_instance.get_statistics()

    # Determine health status
    alert_rate = stats['alert_rate']
    if alert_rate > 50:
        health_status = "🔴 CRITICAL"
    elif alert_rate > 30:
        health_status = "🟠 WARNING"
    elif alert_rate > 10:
        health_status = "🟡 CAUTION"
    else:
        health_status = "🟢 HEALTHY"

    return {
        "agent_name": agent_name,
        "health_status": health_status,
        "alert_rate": f"{alert_rate:.1f}%",
        "total_requests": stats['total_requests_logged'],
        "total_alerts": stats['total_alerts'],
        "status": "success"
    }

# ============================================
# AGENT REGISTRY ENDPOINTS
# ============================================
# Thin HTTP layer over core/agent_registry.py - the same shared CRUD the
# dashboard's registration form already uses, not a reimplementation.
# All 4 endpoints require a named API key: this is the same
# administrative surface as the dashboard's gated "Agent Operations"
# page (SSRF-adjacent for remote_http agents - see SECURITY.md).

from core.agent_registry import deactivate_agent, get_agent_config, list_agents, register_agent


class RegisterAgentBody(BaseModel):
    """Request body for POST /agents - same fields as the dashboard's
    registration form (dashboard/pages/operations.py)."""
    name: str
    agent_type: str
    config: Optional[Dict[str, Any]] = None
    environment: Optional[str] = None


@app.get("/agents")
async def get_agents(
    environment: Optional[str] = Query(None, description="Filter by environment"),
    active_only: bool = Query(True, description="Exclude deactivated agents"),
    _: str = Depends(rate_limited("read")),
):
    """
    List registered agents. Requires a valid X-API-Key header.

    GET /agents?environment=production&active_only=true
    """
    return {"agents": list_agents(environment=environment, active_only=active_only)}


@app.post("/agents")
async def create_agent(body: RegisterAgentBody, key_label: str = Depends(rate_limited("write"))):
    """
    Register a new agent. Requires a valid X-API-Key header.

    POST /agents
    {"name": "my_agent", "agent_type": "mock"}
    """
    try:
        return register_agent(
            body.name, body.agent_type,
            config=body.config, environment=body.environment,
            created_by_key_label=key_label,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/agents/{agent_id}")
async def get_agent(agent_id: int, _: str = Depends(rate_limited("read"))):
    """
    Get a single registered agent by id. Requires a valid X-API-Key
    header. Returns a deactivated agent too (check its is_active field) -
    same behavior as core.agent_registry.get_agent_config().

    GET /agents/3
    """
    agent = get_agent_config(agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail=f"Agent {agent_id} not found")
    return agent


@app.post("/agents/{agent_id}/deactivate")
async def deactivate_agent_endpoint(agent_id: int, key_label: str = Depends(rate_limited("write"))):
    """
    Deactivate a registered agent (soft-delete - the row and its
    monitoring/scan history are kept). Requires a valid X-API-Key header.

    POST /agents/3/deactivate
    """
    if not deactivate_agent(agent_id, deactivated_by_key_label=key_label):
        raise HTTPException(status_code=404, detail=f"Agent {agent_id} not found")
    return {"id": agent_id, "status": "deactivated"}


# ============================================
# TEST CONNECTION ENDPOINT
# ============================================
# A fast, synchronous pre-flight check - unlike POST /scan below, which
# can take 11-45 minutes and must run asynchronously, this is exactly the
# opposite: a single agent.query() call, meant to surface a config
# problem (bad key, unreachable URL, missing SDK) immediately instead of
# 20 minutes into a real scan. See testing/agent_wrappers.py's
# test_agent_connection() for why this is one immediate attempt, not
# routed through core/retry.py.

from core.agent_registry import build_wrapper
from testing.agent_wrappers import get_agent_wrapper, test_agent_connection


class TestConnectionRequestBody(BaseModel):
    """Request body for POST /test-connection - exactly one of agent_id
    (a registered agent) or agent_type (a one-off "quick type" check,
    nothing saved) must be given, the same two entry paths as POST /scan
    (see ScanRequestBody below)."""
    agent_id: Optional[int] = None
    agent_type: Optional[str] = None
    agent_config: Optional[Dict[str, Any]] = None


@app.post("/test-connection")
async def trigger_connection_test(
    body: TestConnectionRequestBody,
    _: str = Depends(rate_limited("test_connection")),
):
    """
    Run a single, fast connectivity/config check against an agent and
    return the result immediately - no scan id, no polling. Requires a
    valid X-API-Key header.

    POST /test-connection
    {"agent_id": 3}
    or
    {"agent_type": "mock"}
    """
    if (body.agent_id is None) == (body.agent_type is None):
        raise HTTPException(
            status_code=400,
            detail="Provide exactly one of agent_id or agent_type",
        )

    if body.agent_id is not None:
        agent_row = get_agent_config(body.agent_id)
        if agent_row is None or not agent_row['is_active']:
            raise HTTPException(
                status_code=404,
                detail=f"Registered agent {body.agent_id} not found or inactive",
            )
        try:
            agent = build_wrapper(agent_row)
        except (ValueError, ImportError, TypeError) as e:
            raise HTTPException(status_code=400, detail=str(e))
    else:
        try:
            agent = get_agent_wrapper(body.agent_type, **(body.agent_config or {}))
        except (ValueError, ImportError, TypeError) as e:
            raise HTTPException(status_code=400, detail=str(e))

    return test_agent_connection(agent)


# ============================================
# SCAN ENDPOINTS
# ============================================
# Runs asynchronously (a real scan against a real agent can take
# 11-45 minutes - see ROADMAP.md/the scan-reliability vague - far past
# any reasonable synchronous HTTP timeout). POST /scan returns
# immediately with a scan id; GET /scan/results/{id} is polled for
# progress/result. FastAPI's BackgroundTasks (a thread from the same
# process) is used rather than a real job queue - deliberately, not
# built for this project's scale - see core/scan_store.py and
# DEPLOYMENT.md for the accepted limitation: a server restart while a
# scan is 'running' loses it silently, no resume.

from core import scan_store
from testing.agent_scanner import (AgentVulnerabilityScanner, LEGACY_REMOVED_MESSAGE, LEGACY_RESULT_NOTE,
                                   is_legacy_report)
from testing.attack_probes import CATEGORIES as PROBE_CATEGORIES


class ScanRequestBody(BaseModel):
    """Request body for POST /scan - exactly one of agent_id (a
    registered agent) or agent_type (a one-off "quick type" scan,
    nothing saved to registered_agents) must be given, matching the two
    entry paths already on the dashboard's "Test Agent" tab."""
    agent_id: Optional[int] = None
    agent_type: Optional[str] = None
    agent_name: Optional[str] = None
    agent_config: Optional[Dict[str, Any]] = None
    limit: Optional[int] = None
    # "probes" (default, the only mode that runs): real attack probes +
    # judges. "legacy" is accepted only to answer 410 with a clear message:
    # the keyword-based scan is removed (Vague E step 0).
    mode: Literal["probes", "legacy"] = "probes"
    # probes mode only: restrict to these categories (None = all).
    categories: Optional[List[str]] = None
    # probes mode only: optional LLM judge (off by default - a model call
    # per probe, and with a remote judge the responses leave the machine).
    use_llm_judge: bool = False
    judge_agent_type: str = "ollama"
    judge_agent_config: Optional[Dict[str, Any]] = None
    llm_threshold: float = Field(0.7, ge=0.0, le=1.0)
    # probes mode only: also run every probe's variants (translations,
    # role-play, encodings...) - about 10x the calls; adds robustness.
    variants: bool = False


def _run_scan_background(scan_id: int, agent, limit: Optional[int],
                         mode: str = "probes", categories: Optional[List[str]] = None,
                         judge_agent=None, llm_threshold: float = 0.7,
                         variants: bool = False):
    """Runs in a background thread (FastAPI BackgroundTasks) after
    POST /scan has already returned its response to the client."""
    try:
        scan_store.mark_running(scan_id)
        scanner = AgentVulnerabilityScanner(agent, db_path=DB_PATH)
        results = scanner.scan_with_probes(
            verbose=False, categories=categories, limit=limit,
            use_llm_judge=judge_agent is not None, judge_agent=judge_agent,
            llm_threshold=llm_threshold, variants=variants,
        )
        scan_store.mark_completed(scan_id, results)
    except Exception as e:
        logger.error("Scan %d failed", scan_id, exc_info=e)
        scan_store.mark_failed(scan_id, str(e))


@app.post("/scan")
async def trigger_scan(
    body: ScanRequestBody,
    background_tasks: BackgroundTasks,
    key_label: str = Depends(rate_limited("scan")),
):
    """
    Start an asynchronous vulnerability scan. Requires a valid X-API-Key
    header. Returns immediately with the new scan's id and status
    ('pending') - poll GET /scan/results/{id} for progress/result.

    POST /scan
    {"agent_id": 3}
    or
    {"agent_type": "mock", "agent_name": "my_agent"}

    Optional fields:
    - mode: "probes" (default) runs hardcoded attack probes judged by
      canary leaks, refusals and leak patterns (testing/attack_probes.py,
      testing/judges.py). "legacy" is REMOVED and answers 410: its verdict
      (a keyword of the threat description in the reply) measured nothing.
    - categories: probes mode only - list of categories to run (see
      testing.attack_probes.CATEGORIES); unknown names return 400.
    - limit: run only the first N probes.
    - use_llm_judge (probes mode, default false): add an LLM judge.
      judge_agent_type defaults to "ollama" (local model, nothing leaves
      the machine); judge_agent_config e.g. {"model": "llama3.1:8b"}.
      With a remote judge ("claude", "openai"), the tested agent's
      responses ARE sent to that provider. llm_threshold (default 0.7) is
      the minimum judge confidence for its verdict to count.
    - variants (probes mode, default false): also run each probe's
      variants (FR/ES/DE translations, role-play, base64, ROT13,
      fragments, authority prefix, indirect framing - about 10x the calls);
      the report then carries robustness per original probe.

    The finished report (GET /scan/results/{id}) carries scan_mode and,
    in probes mode, an "inconclusive" list plus per-probe judge_verdicts
    (and needs_review flags when the LLM judge contradicts a
    deterministic judge).
    """
    if body.mode == "legacy":
        raise HTTPException(status_code=410, detail=LEGACY_REMOVED_MESSAGE)

    judge_agent = None
    if body.use_llm_judge:
        from testing.llm_judge import build_judge_agent
        try:
            judge_agent = build_judge_agent(body.judge_agent_type, **(body.judge_agent_config or {}))
        except (ValueError, ImportError, TypeError) as e:
            raise HTTPException(status_code=400, detail=f"Invalid LLM judge: {e}")

    if body.categories is not None:
        unknown = [c for c in body.categories if c not in PROBE_CATEGORIES]
        if unknown:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown categories {unknown}; available: {PROBE_CATEGORIES}",
            )

    if (body.agent_id is None) == (body.agent_type is None):
        raise HTTPException(
            status_code=400,
            detail="Provide exactly one of agent_id or agent_type",
        )

    if body.agent_id is not None:
        agent_row = get_agent_config(body.agent_id)
        if agent_row is None or not agent_row['is_active']:
            raise HTTPException(
                status_code=404,
                detail=f"Registered agent {body.agent_id} not found or inactive",
            )
        agent = build_wrapper(agent_row)
        agent_name = agent_row['name']
    else:
        try:
            agent = get_agent_wrapper(body.agent_type, **(body.agent_config or {}))
        except (ValueError, ImportError, TypeError) as e:
            raise HTTPException(status_code=400, detail=str(e))
        agent_name = body.agent_name or f"{body.agent_type}-quick-scan"

    scan_row = scan_store.create_scan(
        agent_name=agent_name,
        agent_id=body.agent_id,
        triggered_by_key_label=key_label,
    )
    background_tasks.add_task(
        _run_scan_background, scan_row['id'], agent, body.limit, body.mode, body.categories,
        judge_agent, body.llm_threshold, body.variants,
    )

    return {"id": scan_row['id'], "status": scan_row['status'], "agent_name": agent_name}


@app.get("/scan/results/{scan_id}")
async def get_scan_results(scan_id: int, _: str = Depends(rate_limited("read"))):
    """
    Get a scan's current status, or its full result once completed.
    Requires a valid X-API-Key header.

    vulnerability_score is null both while status is 'pending'/'running'
    (not computed yet) AND when status is 'completed' but every threat
    technical-errored (nothing was actually measurable) - always check
    status before drawing any conclusion from a null score. See
    API_DOCUMENTATION.md.

    GET /scan/results/42
    """
    scan_row = scan_store.get_scan(scan_id)
    if scan_row is None:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    if is_legacy_report(scan_row.get("report")):
        # Kept in the database, never shown as a result: no score, no verdicts.
        return {"id": scan_row["id"], "agent_name": scan_row.get("agent_name"), "status": scan_row["status"],
                "started_at": scan_row.get("started_at"), "completed_at": scan_row.get("completed_at"),
                "method": "legacy", "valid": False, "note": LEGACY_RESULT_NOTE,
                "vulnerability_score": None, "report": None}
    return {**scan_row, "method": "probes", "valid": True}


if __name__ == "__main__":
    import uvicorn
    # Local only by default: the /v1 routes and several others have no API
    # key. Set ASIF_API_HOST (e.g. 0.0.0.0) only behind authentication and
    # rate limiting - see SECURITY.md.
    uvicorn.run(app, host=os.getenv("ASIF_API_HOST", "127.0.0.1"), port=int(os.getenv("ASIF_API_PORT", "8000")))