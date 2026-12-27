"""
FastAPI REST API for Agent Security Intelligence Framework
Exposes threat data from SQLite database
"""

import logging
import os

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from pydantic import BaseModel
import sqlite3
from typing import Any, Dict, List, Optional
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


# Read-only routes of the web front (Vague D1 part 5): default view, figures
# from core.stats (the functions scripts/audit_counts.py prints). The old
# catalogue routes (/threats, /stats, /threat-types, /sources) were removed
# before v2.0.0: /v1 replaces them.
from api.v1 import router as v1_router  # noqa: E402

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
            "/agents": "Registered agents: list, register, deactivate (requires X-API-Key)",
            "/health": "Health check",
            "/v1/...": "Read-only routes of the web front (default view; see /docs)"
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


# ============================================
# MONITORING ENDPOINTS
# ============================================

import sys

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from monitoring.agent_monitor import AgentMonitor
from core.auth import verify_key
from core.rate_limit import check_rate_limit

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
# Thin HTTP layer over core/agent_registry.py - the same shared CRUD that
# scripts/scanner.py uses, not a reimplementation.
# All 4 endpoints require a named API key: this is an administrative
# surface (SSRF-adjacent for remote_http agents - see SECURITY.md).

from core.agent_registry import deactivate_agent, get_agent_config, list_agents, register_agent


class RegisterAgentBody(BaseModel):
    """Request body for POST /agents - same fields as
    core.agent_registry.register_agent()."""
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


if __name__ == "__main__":
    import uvicorn
    # Local only by default: the /v1 routes and several others have no API
    # key. Set ASIF_API_HOST (e.g. 0.0.0.0) only behind authentication and
    # rate limiting - see SECURITY.md.
    uvicorn.run(app, host=os.getenv("ASIF_API_HOST", "127.0.0.1"), port=int(os.getenv("ASIF_API_PORT", "8000")))