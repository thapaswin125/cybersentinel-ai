"""
CyberSentinel AI - Network Monitor
Rule-based threat scoring over a stream of network traffic.

By default the monitor consumes simulated traffic so the project runs
anywhere without packet-capture privileges. The analysis pipeline
(analyze_packet / classify_threat) is source-agnostic: feed it dicts
from any real capture source (scapy, pyshark, flow logs) to use it on
live data.
"""

import json
import logging
import random
import time
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# Well-known ports frequently targeted by attackers
ATTACK_PORTS = {22, 23, 135, 445, 1433, 3389}

# Example blocklist; in production, feed this from OSINTCollector output
DEFAULT_MALICIOUS_IPS = {
    "137.184.9.29",
    "162.243.103.246",
    "79.194.143.100",
    "185.220.101.42",
    "115.50.207.141",
    "187.45.95.254",
}


class NetworkMonitor:
    """Analyzes network packets/flows and flags threats."""

    def __init__(self, malicious_ips=None, threat_threshold=0.4, report_dir="reports"):
        self.malicious_ips = set(malicious_ips) if malicious_ips else set(DEFAULT_MALICIOUS_IPS)
        self.threat_threshold = threat_threshold
        self.report_dir = Path(report_dir)
        self.stats = {
            "packets_captured": 0,
            "threats_detected": 0,
            "start_time": datetime.now(),
            "running": False,
        }
        self.detected_threats = []

    # ------------------------------------------------------------------
    # Traffic source (simulation)
    # ------------------------------------------------------------------
    def simulate_network_traffic(self) -> dict:
        """Produce one simulated packet, weighted toward normal traffic."""
        normal = [
            {"src_ip": "192.168.1.50", "dst_ip": "8.8.8.8", "dst_port": 443, "size": 1200, "rate": 10},
            {"src_ip": "192.168.1.75", "dst_ip": "1.1.1.1", "dst_port": 443, "size": 800, "rate": 5},
            {"src_ip": "192.168.1.20", "dst_ip": "142.250.80.14", "dst_port": 80, "size": 950, "rate": 8},
        ]
        suspicious = [
            {"src_ip": "137.184.9.29", "dst_ip": "192.168.1.100", "dst_port": 22, "size": 64, "rate": 1000},
            {"src_ip": "185.220.101.42", "dst_ip": "192.168.1.25", "dst_port": 445, "size": 32, "rate": 5000},
            {"src_ip": "203.45.78.123", "dst_ip": "192.168.1.10", "dst_port": random.randint(1, 65535), "size": 40, "rate": 2000},
        ]
        # ~80% normal traffic, ~20% suspicious
        pool = normal if random.random() < 0.8 else suspicious
        packet = dict(random.choice(pool))
        packet["timestamp"] = datetime.now().isoformat()
        return packet

    # ------------------------------------------------------------------
    # Analysis
    # ------------------------------------------------------------------
    def analyze_packet(self, packet_data: dict):
        """Score a packet. Returns (threat_score, indicators)."""
        threat_score = 0.0
        indicators = []

        if packet_data.get("src_ip") in self.malicious_ips:
            threat_score += 0.8
            indicators.append("Known malicious IP")

        if packet_data.get("size", 0) < 64:
            threat_score += 0.3
            indicators.append("Suspicious packet size")

        if packet_data.get("rate", 0) > 1000:
            threat_score += 0.5
            indicators.append("High packet rate")

        if packet_data.get("dst_port", 0) in ATTACK_PORTS:
            threat_score += 0.4
            indicators.append("Targeting vulnerable service")

        return threat_score, indicators

    def classify_threat(self, packet_data: dict, indicators) -> str:
        if packet_data.get("rate", 0) > 5000:
            return "DDoS Attack"
        if packet_data.get("src_ip") in self.malicious_ips:
            if packet_data.get("dst_port") == 22:
                return "SSH Brute Force"
            return "Botnet Communication"
        if packet_data.get("size", 0) < 64 and packet_data.get("rate", 0) > 100:
            return "Port Scanning"
        if "High packet rate" in indicators:
            return "Network Flooding"
        return "Network Anomaly"

    def handle_threat_detection(self, packet_data: dict, score: float, indicators) -> dict:
        threat = {
            "threat_id": f"NET{self.stats['threats_detected'] + 1:04d}",
            "threat_type": self.classify_threat(packet_data, indicators),
            "severity": "Critical" if score > 0.8 else "High" if score > 0.5 else "Medium",
            "confidence": round(min(score, 1.0), 2),
            "source_ip": packet_data.get("src_ip", "Unknown"),
            "target_ip": packet_data.get("dst_ip", "Unknown"),
            "target_port": packet_data.get("dst_port", 0),
            "packet_size": packet_data.get("size", 0),
            "packet_rate": packet_data.get("rate", 0),
            "indicators": indicators,
            "timestamp": datetime.now().isoformat(),
            "status": "Active",
        }

        self.stats["threats_detected"] += 1
        self.detected_threats.append(threat)

        logger.warning(
            "THREAT: %s  %s -> %s  severity=%s confidence=%.2f  [%s]",
            threat["threat_type"],
            threat["source_ip"],
            threat["target_ip"],
            threat["severity"],
            threat["confidence"],
            ", ".join(indicators),
        )
        return threat

    # ------------------------------------------------------------------
    # Monitoring loop
    # ------------------------------------------------------------------
    def monitor_network(self, duration=30, packets_per_second=10):
        """Monitor (simulated) traffic for `duration` seconds."""
        logger.info("Starting network monitoring for %ds at ~%d pkt/s", duration, packets_per_second)
        self.stats["running"] = True
        self.stats["start_time"] = datetime.now()
        start_time = time.time()

        try:
            while (time.time() - start_time) < duration and self.stats["running"]:
                packet_data = self.simulate_network_traffic()
                self.stats["packets_captured"] += 1

                threat_score, indicators = self.analyze_packet(packet_data)
                if threat_score >= self.threat_threshold:
                    self.handle_threat_detection(packet_data, threat_score, indicators)

                if self.stats["packets_captured"] % 100 == 0:
                    elapsed = time.time() - start_time
                    logger.info(
                        "Progress: %d packets (%.1f/sec), %d threats",
                        self.stats["packets_captured"],
                        self.stats["packets_captured"] / elapsed,
                        self.stats["threats_detected"],
                    )

                time.sleep(1.0 / packets_per_second)
        except KeyboardInterrupt:
            logger.info("Monitoring stopped by user")

        self.stats["running"] = False
        return self.generate_summary_report()

    def generate_summary_report(self) -> dict:
        duration = (datetime.now() - self.stats["start_time"]).total_seconds()
        report = {
            "monitoring_session": {
                "start_time": self.stats["start_time"].isoformat(),
                "end_time": datetime.now().isoformat(),
                "duration_seconds": round(duration, 1),
                "packets_processed": self.stats["packets_captured"],
                "threats_detected": self.stats["threats_detected"],
                "packets_per_second": round(self.stats["packets_captured"] / max(duration, 1), 1),
                "threat_detection_rate_pct": round(
                    (self.stats["threats_detected"] / max(self.stats["packets_captured"], 1)) * 100, 2
                ),
            },
            "threats": self.detected_threats,
        }

        self.report_dir.mkdir(parents=True, exist_ok=True)
        report_file = self.report_dir / f"network_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)
        logger.info("Report saved: %s", report_file)

        return report


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s")

    print("CyberSentinel AI - Network Monitoring Demo")
    print("=" * 50)
    monitor = NetworkMonitor()
    report = monitor.monitor_network(duration=15, packets_per_second=10)

    session = report["monitoring_session"]
    print(f"\nPackets processed: {session['packets_processed']}")
    print(f"Threats detected:  {session['threats_detected']}")
    print(f"Detection rate:    {session['threat_detection_rate_pct']}%")
