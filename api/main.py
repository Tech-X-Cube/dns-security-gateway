
"""
DNS Security Gateway
FastAPI Backend

Provides HTTP API endpoints for:
- Domain checking
- Health monitoring
- Gateway statistics
- Recent security logs
- Dashboard summary
"""

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from pathlib import Path
import json

from gateway.controller import GatewayController


# =========================================================
# FASTAPI APPLICATION
# =========================================================

app = FastAPI(
    title="DNS Security Gateway API",
    description="API for DNS security inspection, filtering and monitoring.",
    version="1.0.0",
)


@app.middleware("http")
async def support_api_prefix(request: Request, call_next):
    """Allow the frontend to use the same /api URLs in dev and production."""

    path = request.scope["path"]

    if path == "/api" or path.startswith("/api/"):
        request.scope["path"] = path[4:] or "/"

    return await call_next(request)


# =========================================================
# GATEWAY INITIALIZATION
# =========================================================

gateway = GatewayController()


# =========================================================
# LOG FILE
# =========================================================

LOG_FILE = Path("database/dns_requests.log")
FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"


# =========================================================
# STATISTICS
# =========================================================

statistics = {
    "total_requests": 0,
    "allowed_requests": 0,
    "blocked_requests": 0,
    "dga_detections": 0,
    "tunnel_detections": 0,
    "invalid_requests": 0,
}


# =========================================================
# REQUEST MODEL
# =========================================================

class DomainRequest(BaseModel):
    domain: str


# =========================================================
# ROOT ENDPOINT
# =========================================================

@app.get("/")
def root():
    return {
        "project": "DNS Security Gateway",
        "status": "running",
        "version": "1.0.0",
    }


# =========================================================
# HEALTH CHECK
# =========================================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "DNS Security Gateway",
    }


# =========================================================
# DOMAIN CHECK
# =========================================================

@app.post("/check")
def check_domain(request: DomainRequest):

    result = gateway.process_request(request.domain)

    statistics["total_requests"] += 1

    action = result.get("action", "")
    reason = result.get("reason", "").lower()

    if action == "ALLOW":
        statistics["allowed_requests"] += 1

    elif action == "BLOCK":
        statistics["blocked_requests"] += 1

    if "dga" in reason:
        statistics["dga_detections"] += 1

    if "tunneling" in reason or "tunnel" in reason:
        statistics["tunnel_detections"] += 1

    if "invalid domain" in reason:
        statistics["invalid_requests"] += 1

    return result


# =========================================================
# STATISTICS ENDPOINT
# =========================================================

@app.get("/stats")
def get_statistics():

    return {
        "status": "success",
        "statistics": statistics,
    }


# =========================================================
# LOGS ENDPOINT
# =========================================================

@app.get("/logs")
def get_logs():

    if not LOG_FILE.exists():
        return {
            "status": "success",
            "count": 0,
            "logs": [],
        }

    try:

        lines = LOG_FILE.read_text(
            encoding="utf-8",
            errors="ignore"
        ).splitlines()

        recent_logs = lines[-50:]

        return {
            "status": "success",
            "count": len(recent_logs),
            "logs": recent_logs,
        }

    except Exception as error:

        return {
            "status": "error",
            "message": str(error),
            "logs": [],
        }


# =========================================================
# DASHBOARD SUMMARY
# =========================================================

@app.get("/dashboard")
def dashboard():

    recent_logs = []

    if LOG_FILE.exists():

        try:

            lines = LOG_FILE.read_text(
                encoding="utf-8",
                errors="ignore"
            ).splitlines()

            for line in lines[-10:]:

                try:
                    recent_logs.append(json.loads(line))

                except json.JSONDecodeError:
                    continue

        except Exception:
            recent_logs = []

    return {
        "status": "success",

        "service": {
            "name": "DNS Security Gateway",
            "status": "online",
        },

        "statistics": statistics,

        "recent_events": recent_logs,

        "security_modules": {
            "blocklist": "active",
            "dga_detection": "active",
            "dns_tunneling_detection": "active",
            "dns_cache": "active",
            "logging": "active",
        },
    }


# Serve the production frontend from the same origin as the API when it has
# been built with `npm run build`.
if FRONTEND_DIST.exists():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="frontend")

