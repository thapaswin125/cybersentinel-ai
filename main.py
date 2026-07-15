"""
CyberSentinel AI - Main Orchestrator
Wires the modules into an end-to-end SOC pipeline:

    network traffic -> ML anomaly detection -> incident creation -> SOAR response

Usage:
    python main.py demo               # full offline pipeline (default)
    python main.py monitor [--sec N]  # rule-based network monitoring
    python main.py detect             # ML anomaly detection on sample traffic
    python main.py osint              # live OSINT feed collection (needs internet)
"""

import argparse
import asyncio
import logging

from cybersentinel.network_monitor import NetworkMonitor
from cybersentinel.osint_collector import OSINTCollector
from cybersentinel.soar_engine import SOAREngine
from cybersentinel.threat_detector import ThreatDetectionEngine, generate_sample_traffic

logger = logging.getLogger("cybersentinel")


def run_detection():
    """Train the ML detector on baseline traffic and score a mixed sample."""
    print("\n[1] AI THREAT DETECTION")
    print("-" * 60)

    detector = ThreatDetectionEngine()
    traffic = generate_sample_traffic(n_normal=200, n_attacks=10)

    baseline = traffic.iloc[:200]  # normal-only portion
    detector.train(baseline)
    threats = detector.detect_anomalies(traffic)

    print(f"Trained Isolation Forest on {len(baseline)} baseline flows")
    print(f"Scored {len(traffic)} flows -> {len(threats)} anomalies flagged")
    for threat in sorted(threats, key=lambda t: t["confidence"], reverse=True)[:5]:
        print(
            f"  {threat['threat_id']}  {threat['threat_type']:<20} "
            f"severity={threat['severity']:<8} confidence={threat['confidence']:.2f} "
            f"src={threat['source_ip']}"
        )
    if len(threats) > 5:
        print(f"  ... and {len(threats) - 5} more")
    return threats


def run_monitoring(duration=10):
    """Run the rule-based network monitor on simulated traffic."""
    print("\n[2] NETWORK MONITORING")
    print("-" * 60)

    monitor = NetworkMonitor()
    report = monitor.monitor_network(duration=duration, packets_per_second=20)

    session = report["monitoring_session"]
    print(f"Processed {session['packets_processed']} packets in {session['duration_seconds']}s")
    print(f"Detected {session['threats_detected']} threats "
          f"({session['threat_detection_rate_pct']}% of traffic)")
    return report["threats"]


def triage_alerts(threats, min_confidence=0.3):
    """Filter raw alerts the way a SOC triage step would.

    Low-severity, low-confidence anomalies are suppressed instead of
    generating incidents; everything else is escalated.
    """
    escalated, suppressed = [], []
    for threat in threats:
        severity = threat.get("severity", "Low")
        confidence = threat.get("confidence", 0.0)
        if severity in ("High", "Critical") or confidence >= min_confidence:
            escalated.append(threat)
        else:
            suppressed.append(threat)
    return escalated, suppressed


async def run_soar_response(threats):
    """Triage alerts, create incidents, and execute response playbooks."""
    print("\n[3] SOAR AUTOMATED RESPONSE")
    print("-" * 60)

    escalated, suppressed = triage_alerts(threats)
    print(f"Triage: {len(escalated)} alerts escalated, {len(suppressed)} low-confidence alerts suppressed")

    soar = SOAREngine(action_delay=0.1)

    # Deduplicate by source IP so each attacker triggers one incident
    seen_sources = set()
    for threat in escalated:
        source = threat.get("source_ip", "")
        if not source or source in seen_sources:
            continue
        seen_sources.add(source)

        incident = soar.create_incident(
            {
                "title": f"{threat['threat_type']} from {source}",
                "description": f"Auto-generated from detection {threat.get('threat_id', 'N/A')}",
                "severity": threat.get("severity", "Medium"),
                "source_ip": source,
                "target_ip": threat.get("target_ip", threat.get("destination_ip", "")),
                "attack_type": threat["threat_type"],
            }
        )

        if incident.assigned_playbook:
            execution = await soar.execute_playbook(incident.id)
            print(
                f"  {incident.id}  {threat['threat_type']:<22} "
                f"playbook={incident.assigned_playbook:<20} result={execution['status'].value}"
            )
        else:
            print(f"  {incident.id}  {threat['threat_type']:<22} no playbook matched (queued for analyst)")

    metrics = soar.get_metrics()
    print(f"\nIncidents created:   {metrics['total_incidents']}")
    print(f"Playbooks executed:  {metrics['total_executions']}")
    print(f"Success rate:        {metrics['success_rate']}%")
    print(f"Avg response time:   {metrics['average_response_time']}s")
    return metrics


def run_osint():
    """Collect live indicators from public threat-intel feeds."""
    print("\nOSINT COLLECTION (live feeds, requires internet)")
    print("-" * 60)

    collector = OSINTCollector()
    indicators = collector.collect_threat_feeds()
    enriched = collector.enrich_indicators(indicators)
    report = collector.generate_report(enriched)

    print(f"Collected {report['total_indicators']} indicators")
    print(f"Types: {report['indicator_types']}")
    print(f"Categories: {report['threat_categories']}")
    return report


async def run_full_demo(monitor_seconds=10):
    print("=" * 60)
    print("CYBERSENTINEL AI - SECURITY OPERATIONS PIPELINE")
    print("=" * 60)

    ml_threats = run_detection()
    net_threats = run_monitoring(duration=monitor_seconds)
    await run_soar_response(ml_threats + net_threats)

    print("\n" + "=" * 60)
    print("Pipeline complete. Reports written to ./reports/")
    print("Open dashboard/index.html for the web interface.")
    print("=" * 60)


def main():
    parser = argparse.ArgumentParser(description="CyberSentinel AI orchestrator")
    parser.add_argument(
        "command",
        nargs="?",
        default="demo",
        choices=["demo", "monitor", "detect", "osint"],
        help="pipeline stage to run (default: demo)",
    )
    parser.add_argument("--sec", type=int, default=10, help="monitoring duration in seconds")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )
    if not args.verbose:
        # Keep demo output readable; per-packet threat logs show with -v
        logging.getLogger("cybersentinel").setLevel(logging.ERROR)

    if args.command == "demo":
        asyncio.run(run_full_demo(monitor_seconds=args.sec))
    elif args.command == "monitor":
        run_monitoring(duration=args.sec)
    elif args.command == "detect":
        run_detection()
    elif args.command == "osint":
        run_osint()


if __name__ == "__main__":
    main()
