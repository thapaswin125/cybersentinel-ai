"""
CyberSentinel AI - SOAR Automation Engine
Security Orchestration, Automation and Response.

Manages security incidents and executes response playbooks. Action
executors are simulated integrations (firewall, EDR, email gateway);
swap the execute_* methods for real API calls to integrate with your
stack.
"""

import asyncio
import logging
import random
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class IncidentSeverity(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class PlaybookStatus(Enum):
    IDLE = "Idle"
    RUNNING = "Running"
    SUCCESS = "Success"
    FAILED = "Failed"
    PAUSED = "Paused"


class ActionResult(Enum):
    SUCCESS = "Success"
    FAILED = "Failed"
    TIMEOUT = "Timeout"
    PENDING = "Pending"


@dataclass
class SecurityIncident:
    """Security incident data structure."""

    id: str
    title: str
    description: str
    severity: IncidentSeverity
    source_ip: str = ""
    target_ip: str = ""
    attack_type: str = ""
    created_at: str = ""
    updated_at: str = ""
    status: str = "Open"
    assigned_playbook: str = ""

    def __post_init__(self):
        if not self.created_at:
            self.created_at = datetime.now().isoformat()
        if not self.updated_at:
            self.updated_at = self.created_at


@dataclass
class PlaybookAction:
    """Individual action within a playbook."""

    id: str
    name: str
    action_type: str
    parameters: Dict[str, Any]
    timeout: int = 60
    max_retries: int = 3
    depends_on: List[str] = field(default_factory=list)


class SOAREngine:
    """Security Orchestration, Automation and Response engine.

    Args:
        action_delay: seconds to sleep per simulated action (models the
            latency of a real integration call; set to 0 in tests).
    """

    def __init__(self, action_delay: float = 0.2):
        self.incidents: Dict[str, SecurityIncident] = {}
        self.playbooks: Dict[str, Dict] = {}
        self.executions: Dict[str, Dict] = {}
        self.action_delay = action_delay
        self._initialize_default_playbooks()

    # ------------------------------------------------------------------
    # Playbook definitions
    # ------------------------------------------------------------------
    def _initialize_default_playbooks(self):
        self.playbooks = {
            "ddos_response": {
                "id": "ddos_response",
                "name": "DDoS Attack Response",
                "description": "Automated response to DDoS attacks",
                "actions": [
                    PlaybookAction(
                        id="block_source_ip",
                        name="Block Source IP at Firewall",
                        action_type="firewall_block",
                        parameters={"ip_list": "{{incident.source_ip}}"},
                    ),
                    PlaybookAction(
                        id="rate_limit_enable",
                        name="Enable Rate Limiting",
                        action_type="rate_limit",
                        parameters={"target": "{{incident.target_ip}}", "limit": 100},
                        depends_on=["block_source_ip"],
                    ),
                    PlaybookAction(
                        id="notify_soc",
                        name="Notify SOC Team",
                        action_type="notification",
                        parameters={"channel": "slack", "message": "DDoS attack detected and blocked"},
                        depends_on=["rate_limit_enable"],
                    ),
                ],
            },
            "malware_containment": {
                "id": "malware_containment",
                "name": "Malware Containment and Analysis",
                "description": "Automated malware containment and forensic analysis",
                "actions": [
                    PlaybookAction(
                        id="isolate_host",
                        name="Isolate Infected Host",
                        action_type="edr_isolate",
                        parameters={"host_ip": "{{incident.source_ip}}", "isolation_type": "network"},
                    ),
                    PlaybookAction(
                        id="collect_forensics",
                        name="Collect Forensic Data",
                        action_type="forensics_collection",
                        parameters={"data_types": ["memory", "disk", "network"]},
                        depends_on=["isolate_host"],
                    ),
                    PlaybookAction(
                        id="update_iocs",
                        name="Update IOC Database",
                        action_type="ioc_update",
                        parameters={"source": "forensics_data"},
                        depends_on=["collect_forensics"],
                    ),
                ],
            },
            "phishing_response": {
                "id": "phishing_response",
                "name": "Phishing Email Response",
                "description": "Automated phishing email detection and remediation",
                "actions": [
                    PlaybookAction(
                        id="block_sender_domain",
                        name="Block Sender Domain",
                        action_type="email_block",
                        parameters={"domain": "{{incident.sender_domain}}"},
                    ),
                    PlaybookAction(
                        id="quarantine_emails",
                        name="Quarantine Similar Emails",
                        action_type="email_quarantine",
                        parameters={"search_criteria": "sender:{{incident.sender_domain}}"},
                        depends_on=["block_sender_domain"],
                    ),
                    PlaybookAction(
                        id="user_notification",
                        name="Notify Affected Users",
                        action_type="user_notification",
                        parameters={"template": "phishing_warning"},
                        depends_on=["quarantine_emails"],
                    ),
                ],
            },
            "generic_response": {
                "id": "generic_response",
                "name": "Generic Threat Response",
                "description": "Baseline containment for uncategorized threats",
                "actions": [
                    PlaybookAction(
                        id="block_source_ip",
                        name="Block Source IP at Firewall",
                        action_type="firewall_block",
                        parameters={"ip_list": "{{incident.source_ip}}"},
                    ),
                    PlaybookAction(
                        id="notify_soc",
                        name="Notify SOC Team",
                        action_type="notification",
                        parameters={"channel": "slack", "message": "Anomalous activity contained"},
                        depends_on=["block_source_ip"],
                    ),
                ],
            },
        }

    # ------------------------------------------------------------------
    # Incident management
    # ------------------------------------------------------------------
    def create_incident(self, incident_data: Dict[str, Any]) -> SecurityIncident:
        incident = SecurityIncident(
            id=f"INC-{uuid.uuid4().hex[:8]}",
            title=incident_data.get("title", "Unknown Incident"),
            description=incident_data.get("description", ""),
            severity=IncidentSeverity(incident_data.get("severity", "Medium")),
            source_ip=incident_data.get("source_ip", ""),
            target_ip=incident_data.get("target_ip", ""),
            attack_type=incident_data.get("attack_type", "unknown"),
        )
        self.incidents[incident.id] = incident
        logger.info("Created incident %s: %s", incident.id, incident.title)

        assigned = self.select_playbook(incident)
        if assigned:
            incident.assigned_playbook = assigned
            logger.info("Assigned playbook %s to incident %s", assigned, incident.id)
        return incident

    def select_playbook(self, incident: SecurityIncident) -> Optional[str]:
        attack_type = incident.attack_type.lower()
        severity = incident.severity.value.lower()

        if "ddos" in attack_type or "flood" in attack_type:
            return "ddos_response"
        if "malware" in attack_type or "botnet" in attack_type:
            return "malware_containment"
        if "phish" in attack_type:
            return "phishing_response"
        if severity in ("high", "critical"):
            return "generic_response"
        return None

    # ------------------------------------------------------------------
    # Playbook execution
    # ------------------------------------------------------------------
    async def execute_playbook(self, incident_id: str, playbook_id: str = None) -> Dict[str, Any]:
        if incident_id not in self.incidents:
            raise ValueError(f"Incident {incident_id} not found")

        incident = self.incidents[incident_id]
        playbook_id = playbook_id or incident.assigned_playbook
        if not playbook_id or playbook_id not in self.playbooks:
            raise ValueError(f"Playbook {playbook_id!r} not found")

        playbook = self.playbooks[playbook_id]
        execution = {
            "execution_id": f"exec-{uuid.uuid4().hex[:8]}",
            "incident_id": incident_id,
            "playbook_id": playbook_id,
            "status": PlaybookStatus.RUNNING,
            "started_at": datetime.now().isoformat(),
            "actions_completed": [],
            "actions_failed": [],
        }
        self.executions[execution["execution_id"]] = execution
        logger.info("Started playbook %s for incident %s", playbook_id, incident_id)

        try:
            for action in playbook["actions"]:
                if not all(dep in execution["actions_completed"] for dep in action.depends_on):
                    logger.warning("Dependencies not met for action %s; skipping", action.id)
                    continue

                logger.info("Executing action: %s", action.name)
                result = await self.execute_action(action, incident)
                if result == ActionResult.SUCCESS:
                    execution["actions_completed"].append(action.id)
                else:
                    execution["actions_failed"].append(action.id)
                    logger.error("Action %s failed", action.name)

            execution["status"] = (
                PlaybookStatus.FAILED if execution["actions_failed"] else PlaybookStatus.SUCCESS
            )
            if execution["status"] == PlaybookStatus.SUCCESS:
                incident.status = "Contained"
                incident.updated_at = datetime.now().isoformat()
        except Exception as exc:
            logger.error("Playbook execution failed: %s", exc)
            execution["status"] = PlaybookStatus.FAILED
        finally:
            execution["completed_at"] = datetime.now().isoformat()

        return execution

    async def execute_action(self, action: PlaybookAction, incident: SecurityIncident) -> ActionResult:
        """Execute one action against the (simulated) integration layer."""
        try:
            await asyncio.sleep(self.action_delay)

            if action.action_type == "firewall_block":
                logger.info("Blocked IP %s at firewall", incident.source_ip)
            elif action.action_type == "edr_isolate":
                logger.info("Isolated host %s from network", incident.source_ip)
            elif action.action_type == "email_block":
                logger.info("Blocked sender domain for incident %s", incident.id)
            elif action.action_type == "notification":
                logger.info("Notified SOC: %s", action.parameters.get("message", ""))
            else:
                # Generic simulated action with a small failure rate
                if random.random() < 0.05:
                    return ActionResult.FAILED
                logger.info("Executed action %s", action.name)

            return ActionResult.SUCCESS
        except Exception as exc:
            logger.error("Action execution failed: %s", exc)
            return ActionResult.FAILED

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------
    def get_incident_status(self, incident_id: str) -> Dict[str, Any]:
        if incident_id not in self.incidents:
            return {"error": "Incident not found"}
        return {
            "incident": asdict(self.incidents[incident_id]),
            "executions": [e for e in self.executions.values() if e["incident_id"] == incident_id],
        }

    def get_metrics(self) -> Dict[str, Any]:
        total_executions = len(self.executions)
        successful = sum(
            1 for e in self.executions.values() if e["status"] == PlaybookStatus.SUCCESS
        )

        completed = [e for e in self.executions.values() if "completed_at" in e]
        avg_response_time = 0.0
        if completed:
            total_time = sum(
                (
                    datetime.fromisoformat(e["completed_at"])
                    - datetime.fromisoformat(e["started_at"])
                ).total_seconds()
                for e in completed
            )
            avg_response_time = total_time / len(completed)

        return {
            "total_incidents": len(self.incidents),
            "total_executions": total_executions,
            "successful_executions": successful,
            "success_rate": round(successful / total_executions * 100, 2) if total_executions else 0.0,
            "average_response_time": round(avg_response_time, 2),
            "active_playbooks": len(self.playbooks),
        }


if __name__ == "__main__":

    async def main():
        logging.basicConfig(level=logging.INFO)
        soar = SOAREngine()

        print("=== CyberSentinel AI SOAR Engine ===\n")

        ddos = soar.create_incident(
            {
                "title": "DDoS Attack Detected",
                "description": "High volume traffic from multiple sources",
                "severity": "High",
                "source_ip": "185.220.101.42",
                "target_ip": "192.168.1.100",
                "attack_type": "ddos",
            }
        )
        malware = soar.create_incident(
            {
                "title": "Malware Communication Detected",
                "description": "Suspicious outbound connection to known C2 server",
                "severity": "Critical",
                "source_ip": "192.168.1.105",
                "target_ip": "203.0.113.50",
                "attack_type": "malware",
            }
        )

        for incident in (ddos, malware):
            execution = await soar.execute_playbook(incident.id)
            print(f"{incident.id} ({incident.attack_type}): {execution['status'].value}")

        metrics = soar.get_metrics()
        print(f"\nSuccess rate: {metrics['success_rate']}%")
        print(f"Avg response time: {metrics['average_response_time']}s")

    asyncio.run(main())
