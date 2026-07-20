"""
CyberSentinel AI - REST API service
Exposes the detection, monitoring, OSINT, and SOAR modules as an HTTP
API and serves the web dashboard.

Run locally:
    uvicorn cybersentinel.api:app --host 0.0.0.0 --port 8000

Configuration (environment variables):
    CYBERSENTINEL_API_KEY   if set, all /api/* requests must send it in
                            the X-API-Key header. ALWAYS set this in
                            production; without it the API is open.
    CYBERSENTINEL_DB        SQLite database path (default: data/cybersentinel.db)
"""

import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import List, Optional

import pandas as pd
from fastapi import Depends, FastAPI, HTTPException, Query, Security
from fastapi.responses import FileResponse
from fastapi.security.api_key import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from cybersentinel import __version__
from cybersentinel.network_monitor import NetworkMonitor
from cybersentinel.osint_collector import OSINTCollector
from cybersentinel.soar_engine import SOAREngine
from cybersentinel.storage import Storage
from cybersentinel.threat_detector import (
    FEATURE_COLUMNS,
    ThreatDetectionEngine,
    generate_sample_traffic,
)

logger = logging.getLogger(__name__)

DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"

# ----------------------------------------------------------------------
# Application state
# ----------------------------------------------------------------------
state = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    db_path = os.environ.get("CYBERSENTINEL_DB", "data/cybersentinel.db")
    state["storage"] = Storage(db_path)
    state["soar"] = SOAREngine(action_delay=0.05)

    detector = ThreatDetectionEngine()
    detector.train(generate_sample_traffic(n_normal=500, n_attacks=0))
    state["detector"] = detector

    state["started_at"] = datetime.now().isoformat()
    logger.info("CyberSentinel API started (db=%s)", db_path)
    yield
    state["storage"].close()


app = FastAPI(
    title="CyberSentinel AI",
    description="Security operations API: ML threat detection, network monitoring, "
    "OSINT collection, and SOAR automated response.",
    version=__version__,
    lifespan=lifespan,
)

# ----------------------------------------------------------------------
# Authentication
# ----------------------------------------------------------------------
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


async def require_api_key(provided: Optional[str] = Security(api_key_header)):
    expected = os.environ.get("CYBERSENTINEL_API_KEY")
    if expected and provided != expected:
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    return True


# ----------------------------------------------------------------------
# Request/response models
# ----------------------------------------------------------------------
class FlowRecord(BaseModel):
    """One network flow to analyze."""

    packet_size: float
    protocol_type: float = 1
    duration: float = 0
    src_bytes: float = 0
    dst_bytes: float = 0
    flow_duration: float = 0
    inter_packet_time: float = 0
    packet_rate: float = 0
    src_ip: str = "unknown"
    dst_ip: str = "unknown"


class DetectRequest(BaseModel):
    flows: List[FlowRecord] = Field(default_factory=list, description="Flows to score; empty = use sample traffic")


class IncidentRequest(BaseModel):
    title: str
    description: str = ""
    severity: str = "Medium"
    source_ip: str = ""
    target_ip: str = ""
    attack_type: str = "unknown"
    auto_respond: bool = True


# ----------------------------------------------------------------------
# Health & metadata
# ----------------------------------------------------------------------
@app.get("/health")
async def health():
    return {"status": "ok", "version": __version__, "started_at": state.get("started_at")}


# ----------------------------------------------------------------------
# Detection
# ----------------------------------------------------------------------
@app.post("/api/detect", dependencies=[Depends(require_api_key)])
async def detect(request: DetectRequest):
    """Score network flows with the ML detector and persist any threats."""
    if request.flows:
        traffic = pd.DataFrame([flow.model_dump() for flow in request.flows])
    else:
        traffic = generate_sample_traffic(n_normal=100, n_attacks=8, seed=None)

    threats = state["detector"].detect_anomalies(traffic)
    for threat in threats:
        state["storage"].add_threat(threat, detected_by="ml_detector")

    return {"flows_scored": len(traffic), "threats": threats}


@app.get("/api/threats", dependencies=[Depends(require_api_key)])
async def list_threats(limit: int = Query(50, ge=1, le=500)):
    return {"threats": state["storage"].recent_threats(limit)}


# ----------------------------------------------------------------------
# Network monitoring
# ----------------------------------------------------------------------
@app.post("/api/monitor/run", dependencies=[Depends(require_api_key)])
async def run_monitor(duration: int = Query(5, ge=1, le=60)):
    """Run a monitoring session (simulated traffic source) and persist threats.

    Blocklist is seeded from stored high-confidence OSINT IP indicators.
    """
    blocklist = state["storage"].malicious_ips()
    monitor = NetworkMonitor(malicious_ips=blocklist or None)
    report = monitor.monitor_network(duration=duration, packets_per_second=20)

    for threat in report["threats"]:
        state["storage"].add_threat(threat, detected_by="network_monitor")

    return {"session": report["monitoring_session"], "threats_detected": len(report["threats"])}


# ----------------------------------------------------------------------
# Incidents / SOAR
# ----------------------------------------------------------------------
@app.post("/api/incidents", dependencies=[Depends(require_api_key)])
async def create_incident(request: IncidentRequest):
    """Create an incident; optionally execute its response playbook."""
    soar: SOAREngine = state["soar"]
    incident = soar.create_incident(request.model_dump(exclude={"auto_respond"}))

    record = {
        "id": incident.id,
        "title": incident.title,
        "severity": incident.severity.value,
        "attack_type": incident.attack_type,
        "source_ip": incident.source_ip,
        "target_ip": incident.target_ip,
        "status": incident.status,
        "playbook": incident.assigned_playbook,
        "created_at": incident.created_at,
    }

    execution = None
    if request.auto_respond and incident.assigned_playbook:
        execution = await soar.execute_playbook(incident.id)
        record["status"] = soar.incidents[incident.id].status
        record["playbook_result"] = execution["status"].value

    state["storage"].upsert_incident(record)
    return {
        "incident": record,
        "execution": {
            "status": execution["status"].value,
            "actions_completed": execution["actions_completed"],
            "actions_failed": execution["actions_failed"],
        }
        if execution
        else None,
    }


@app.get("/api/incidents", dependencies=[Depends(require_api_key)])
async def list_incidents(limit: int = Query(50, ge=1, le=500)):
    return {"incidents": state["storage"].list_incidents(limit)}


@app.get("/api/metrics", dependencies=[Depends(require_api_key)])
async def metrics():
    return {
        "soar": state["soar"].get_metrics(),
        "threats": state["storage"].threat_counts(),
        "indicators": state["storage"].indicator_counts(),
    }


# ----------------------------------------------------------------------
# OSINT
# ----------------------------------------------------------------------
@app.post("/api/osint/refresh", dependencies=[Depends(require_api_key)])
async def refresh_osint():
    """Pull live indicators from configured threat-intel feeds (network required)."""
    collector = OSINTCollector()
    indicators = collector.collect_threat_feeds()
    enriched = collector.enrich_indicators(indicators)
    added = state["storage"].add_indicators(enriched)
    return {"collected": len(enriched), "new": added}


@app.get("/api/osint/indicators", dependencies=[Depends(require_api_key)])
async def list_indicators(
    limit: int = Query(100, ge=1, le=1000), type: Optional[str] = None
):
    return {"indicators": state["storage"].list_indicators(limit, ioc_type=type)}


# ----------------------------------------------------------------------
# Dashboard summary (single call powering the web UI)
# ----------------------------------------------------------------------
@app.get("/api/summary", dependencies=[Depends(require_api_key)])
async def summary():
    storage: Storage = state["storage"]
    threat_counts = storage.threat_counts()
    recent = storage.recent_threats(10)
    incidents = storage.list_incidents(10)
    soar_metrics = state["soar"].get_metrics()
    indicator_counts = storage.indicator_counts()

    contained = sum(1 for i in incidents if i["status"] == "Contained")
    return {
        "generated_at": datetime.now().isoformat(),
        "stats": {
            "active_threats": threat_counts["total"],
            "blocked_attacks": contained,
            "threats_by_severity": threat_counts["by_severity"],
            "indicators_total": indicator_counts["total"],
            "indicators_by_type": indicator_counts["by_type"],
        },
        "recent_threats": recent,
        "incidents": incidents,
        "soar": soar_metrics,
    }


# ----------------------------------------------------------------------
# Dashboard static files
# ----------------------------------------------------------------------
if DASHBOARD_DIR.is_dir():

    @app.get("/", include_in_schema=False)
    async def dashboard_index():
        return FileResponse(DASHBOARD_DIR / "index.html")

    app.mount("/", StaticFiles(directory=str(DASHBOARD_DIR)), name="dashboard")
