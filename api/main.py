"""
DNS Security Gateway
FastAPI API
"""

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

import numpy as np

from gateway.controller import GatewayController
from gateway_logging.logger import read_logs


# =========================================================
# APPLICATION
# =========================================================

app = FastAPI(
    title="DNS Security Gateway",
    description="AI-powered DNS security gateway",
    version="1.0.0"
)


# =========================================================
# GATEWAY INITIALIZATION
# =========================================================

gateway = GatewayController()


# =========================================================
# REQUEST MODEL
# =========================================================

class DNSRequest(BaseModel):
    domain: str


# =========================================================
# JSON CONVERTER
# =========================================================

def make_json_safe(value):

    if isinstance(value, dict):
        return {
            str(key): make_json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [
            make_json_safe(item)
            for item in value
        ]

    if isinstance(value, np.ndarray):
        return [
            make_json_safe(item)
            for item in value.tolist()
        ]

    if isinstance(value, np.integer):
        return int(value)

    if isinstance(value, np.floating):
        return float(value)

    if isinstance(value, np.bool_):
        return bool(value)

    return value


# =========================================================
# ROOT
# =========================================================

@app.get("/")
def root():

    return {
        "service": "DNS Security Gateway",
        "status": "running",
        "version": "1.0.0"
    }


# =========================================================
# HEALTH CHECK
# =========================================================

@app.get("/health")
def health():

    return {
        "status": "healthy",
        "service": "DNS Security Gateway"
    }


# =========================================================
# DOMAIN SECURITY CHECK
# =========================================================

@app.post("/check")
def check_domain(request: DNSRequest):

    result = gateway.process_request(
        request.domain
    )

    safe_result = make_json_safe(result)

    return JSONResponse(
        content=safe_result
    )


# =========================================================
# DASHBOARD STATISTICS
# =========================================================

@app.get("/stats")
def get_stats():

    logs = read_logs()

    total_requests = len(logs)

    allowed_requests = sum(
        1
        for log in logs
        if str(log.get("action", "")).upper() == "ALLOW"
    )

    blocked_requests = sum(
        1
        for log in logs
        if str(log.get("action", "")).upper() == "BLOCK"
    )

    dga_detections = sum(
        1
        for log in logs
        if log.get("dga_detected", False) is True
    )

    tunnel_detections = sum(
        1
        for log in logs
        if log.get("tunnel_detected", False) is True
    )

    invalid_requests = sum(
        1
        for log in logs
        if str(log.get("security_status", "")).upper()
        == "INVALID"
    )

    return {
        "statistics": {
            "total_requests": total_requests,
            "allowed_requests": allowed_requests,
            "blocked_requests": blocked_requests,
            "dga_detections": dga_detections,
            "tunnel_detections": tunnel_detections,
            "invalid_requests": invalid_requests
        }
    }


# =========================================================
# DASHBOARD LOGS
# =========================================================

@app.get("/logs")
def get_logs():

    logs = read_logs()

    return {
        "logs": logs
    }