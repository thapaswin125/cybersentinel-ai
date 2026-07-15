# CyberSentinel AI

A modular security-operations platform demonstrating how the core pieces of a modern SOC fit together: **ML-based threat detection**, **network monitoring**, **OSINT threat-intelligence collection**, and **SOAR automated response** — wired into a single working pipeline.

```
network traffic ──> ML anomaly detection ──> incident creation ──> automated response
                          │                                              │
   OSINT feeds ──> IOC blocklists ──> rule-based monitoring ──> response playbooks
```

## What it does

| Module | File | Description |
|--------|------|-------------|
| Threat Detector | `cybersentinel/threat_detector.py` | Isolation Forest anomaly detection over network-flow features (packet size, rate, bytes, duration), with rule-based threat classification and severity scoring. Optional LSTM model when TensorFlow is installed. |
| Network Monitor | `cybersentinel/network_monitor.py` | Rule-based threat scoring over a traffic stream: blocklisted IPs, scan-sized packets, flood-level packet rates, attacks on vulnerable ports (SSH, SMB, RDP...). |
| OSINT Collector | `cybersentinel/osint_collector.py` | Pulls **live indicators** from public abuse.ch threat feeds (Feodo Tracker, SSLBL, URLhaus), extracts IOCs (IPs, domains, URLs, hashes) from free text, and enriches them with confidence and category. |
| SOAR Engine | `cybersentinel/soar_engine.py` | Incident management plus response playbooks (DDoS response, malware containment, phishing remediation) with dependency-ordered actions and execution metrics. |
| Dashboard | `dashboard/` | Static web UI visualizing the platform's modules (Chart.js). |

## Quick start

Requires Python 3.9+.

```bash
git clone https://github.com/thapaswin125/cybersentinel-ai.git
cd cybersentinel-ai
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Run the full pipeline: detection -> monitoring -> automated response
python main.py demo
```

Example output:

```
[1] AI THREAT DETECTION
Trained Isolation Forest on 200 baseline flows
Scored 210 flows -> 12 anomalies flagged
  TH201  DDoS Attack          severity=High     confidence=0.61 src=185.220.101.47
...
[3] SOAR AUTOMATED RESPONSE
  INC-3f9a21bc  DDoS Attack            playbook=ddos_response       result=Success
Success rate:        100.0%
```

Individual stages:

```bash
python main.py detect            # ML anomaly detection on sample traffic
python main.py monitor --sec 20  # rule-based network monitoring
python main.py osint             # live threat-feed collection (needs internet)
```

Session reports are written to `./reports/`.

### Dashboard

Open `dashboard/index.html` in a browser, or serve it:

```bash
python -m http.server 8080 --directory dashboard
```

### Docker

```bash
docker compose up --build
# pipeline output in the container logs; dashboard at http://localhost:8080
```

### Tests

```bash
pip install pytest pytest-asyncio
pytest
```

## Design notes & honest limitations

This is a **portfolio / learning project**, and it is honest about what is real and what is simulated:

- **Real:** the ML detection pipeline (train on baseline, score new traffic), the OSINT feed collection (live HTTP pulls from abuse.ch), the IOC extraction, the SOAR playbook engine and its dependency resolution, and the test suite.
- **Simulated:** the network traffic source (a generator, so the project runs anywhere without packet-capture privileges) and the SOAR integration layer (firewall/EDR/email actions are logged, not executed). Both have clean seams — feed `NetworkMonitor.analyze_packet()` dicts from scapy/pyshark for live capture, or replace `SOAREngine.execute_action()` with real API calls.

Things I would add for production use: persistent storage for incidents and IOCs, authentication, a REST API between the dashboard and the backend, model retraining on labeled data, and rate-limited feed scheduling.

## Project structure

```
cybersentinel-ai/
├── cybersentinel/          # Python package
│   ├── threat_detector.py
│   ├── network_monitor.py
│   ├── osint_collector.py
│   └── soar_engine.py
├── dashboard/              # static web UI
├── tests/                  # pytest suite
├── main.py                 # pipeline orchestrator CLI
├── requirements.txt
├── Dockerfile
└── docker-compose.yml
```

## License

MIT — see [LICENSE](LICENSE).
