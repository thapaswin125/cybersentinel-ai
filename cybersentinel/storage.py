"""
CyberSentinel AI - Persistence layer
SQLite-backed storage for threats, incidents, and OSINT indicators.

Uses the standard library sqlite3 module so the product has zero
database dependencies; point CYBERSENTINEL_DB at a mounted volume in
production deployments.
"""

import json
import logging
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS threats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL,
    source_ip TEXT,
    target_ip TEXT,
    detected_by TEXT,
    detected_at TEXT NOT NULL,
    details TEXT
);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    attack_type TEXT,
    source_ip TEXT,
    target_ip TEXT,
    status TEXT NOT NULL DEFAULT 'Open',
    playbook TEXT,
    playbook_result TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    value TEXT NOT NULL,
    type TEXT NOT NULL,
    source TEXT,
    confidence REAL,
    categories TEXT,
    collected_at TEXT NOT NULL,
    UNIQUE(value, source)
);
"""


class Storage:
    """Thread-safe SQLite storage for the API service."""

    def __init__(self, db_path="cybersentinel.db"):
        self.db_path = str(db_path)
        self._lock = threading.Lock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        logger.info("Storage initialized at %s", self.db_path)

    # ------------------------------------------------------------------
    # Threats
    # ------------------------------------------------------------------
    def add_threat(self, threat: dict, detected_by: str) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO threats
                   (threat_id, threat_type, severity, confidence, source_ip,
                    target_ip, detected_by, detected_at, details)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    threat.get("threat_id", ""),
                    threat.get("threat_type", "Unknown"),
                    threat.get("severity", "Low"),
                    float(threat.get("confidence", 0.0)),
                    str(threat.get("source_ip", "")),
                    str(threat.get("target_ip", threat.get("destination_ip", ""))),
                    detected_by,
                    threat.get("timestamp", datetime.now().isoformat()),
                    json.dumps(threat, default=str),
                ),
            )
            self._conn.commit()

    def recent_threats(self, limit=50) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM threats ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def threat_counts(self) -> dict:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
            by_severity = self._conn.execute(
                "SELECT severity, COUNT(*) AS n FROM threats GROUP BY severity"
            ).fetchall()
        return {"total": total, "by_severity": {r["severity"]: r["n"] for r in by_severity}}

    # ------------------------------------------------------------------
    # Incidents
    # ------------------------------------------------------------------
    def upsert_incident(self, incident: dict) -> None:
        with self._lock:
            self._conn.execute(
                """INSERT INTO incidents
                   (id, title, severity, attack_type, source_ip, target_ip,
                    status, playbook, playbook_result, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET
                     status=excluded.status,
                     playbook=excluded.playbook,
                     playbook_result=excluded.playbook_result,
                     updated_at=excluded.updated_at""",
                (
                    incident["id"],
                    incident.get("title", ""),
                    incident.get("severity", "Medium"),
                    incident.get("attack_type", ""),
                    incident.get("source_ip", ""),
                    incident.get("target_ip", ""),
                    incident.get("status", "Open"),
                    incident.get("playbook", ""),
                    incident.get("playbook_result", ""),
                    incident.get("created_at", datetime.now().isoformat()),
                    datetime.now().isoformat(),
                ),
            )
            self._conn.commit()

    def list_incidents(self, limit=50) -> list:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # OSINT indicators
    # ------------------------------------------------------------------
    def add_indicators(self, indicators: list) -> int:
        added = 0
        with self._lock:
            for ind in indicators:
                cursor = self._conn.execute(
                    """INSERT OR IGNORE INTO indicators
                       (value, type, source, confidence, categories, collected_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        ind.get("value", ""),
                        ind.get("type", "unknown"),
                        ind.get("source", ""),
                        float(ind.get("confidence", 0.5)),
                        json.dumps(ind.get("threat_categories", [])),
                        ind.get("collected_at", datetime.now().isoformat()),
                    ),
                )
                added += cursor.rowcount
            self._conn.commit()
        return added

    def list_indicators(self, limit=100, ioc_type=None) -> list:
        query = "SELECT * FROM indicators"
        params = []
        if ioc_type:
            query += " WHERE type = ?"
            params.append(ioc_type)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def indicator_counts(self) -> dict:
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
            by_type = self._conn.execute(
                "SELECT type, COUNT(*) AS n FROM indicators GROUP BY type"
            ).fetchall()
        return {"total": total, "by_type": {r["type"]: r["n"] for r in by_type}}

    def malicious_ips(self, limit=500) -> set:
        """High-confidence IP indicators, usable as a monitor blocklist."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT value FROM indicators WHERE type='ip' AND confidence >= 0.8 "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return {row["value"] for row in rows}

    def close(self):
        with self._lock:
            self._conn.close()
