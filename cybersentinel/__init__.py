"""CyberSentinel AI - modular security operations toolkit.

Modules:
    threat_detector  - ML-based anomaly detection (Isolation Forest, optional LSTM)
    network_monitor  - network traffic analysis with rule-based threat scoring
    osint_collector  - threat-intel feed collection and IOC extraction
    soar_engine      - incident management and automated response playbooks
"""

__version__ = "1.1.0"

from cybersentinel.threat_detector import ThreatDetectionEngine
from cybersentinel.network_monitor import NetworkMonitor
from cybersentinel.osint_collector import OSINTCollector
from cybersentinel.soar_engine import SOAREngine

__all__ = [
    "ThreatDetectionEngine",
    "NetworkMonitor",
    "OSINTCollector",
    "SOAREngine",
]
