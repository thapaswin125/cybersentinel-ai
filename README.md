# CyberSentinel AI

[![CI](https://github.com/thapaswin125/cybersentinel-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/thapaswin125/cybersentinel-ai/actions/workflows/ci.yml)

A self-hostable security-operations platform: **ML threat detection**, **network monitoring**, **OSINT threat-intelligence collection**, and **SOAR automated response** — exposed as a REST API with a real-time web dashboard, deployable with one Docker command.

```
                       ┌─────────────────────────────┐
  network flows ─────> │  REST API  (FastAPI)        │ ────> web dashboard
  OSINT feeds ───────> │  ML detection · monitoring  │       (live data)
  incidents ─────────> │  SOAR playbooks · SQLite    │
                       └─────────────────────────────┘
```

## Quick start

### Docker (recommended)

```bash
git clone https://github.com/thapaswin125/cybersentinel-ai.git
cd cybersentinel-ai
docker compose up --build
```

Open **http://localhost:8000** — the dashboard is served by the API and switches to live data automatically. Interactive API docs are at **http://localhost:8000/docs**.

### From source

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn cybersentinel.api:app --port 8000
```

There is also a CLI pipeline that runs everything offline without the server:

```bash
python main.py demo      # detection -> monitoring -> triage -> SOAR response
```

## Using the API

```bash
# Score network flows with the ML detector (empty body = sample traffic)
curl -X POST localhost:8000/api/detect -H "Content-Type: application/json" -d '{"flows": []}'

# Run a monitoring session; blocklist is seeded from stored OSINT indicators
curl -X POST "localhost:8000/api/monitor/run?duration=10"

# Pull live indicators from abuse.ch threat feeds into the IOC database
curl -X POST localhost:8000/api/osint/refresh

# Create an incident and let SOAR execute the matching playbook
curl -X POST localhost:8000/api/incidents -H "Content-Type: application/json" \
  -d '{"title":"DDoS on web tier","severity":"High","source_ip":"203.0.113.9","attack_type":"ddos"}'
```

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Liveness probe (public) |
| `/api/detect` | POST | Score flows with the ML detector; threats are persisted |
| `/api/threats` | GET | Recent detected threats |
| `/api/monitor/run` | POST | Run a monitoring session (OSINT-seeded blocklist) |
| `/api/incidents` | GET/POST | List incidents / create one (optionally auto-respond) |
| `/api/osint/refresh` | POST | Collect live IOCs from threat feeds |
| `/api/osint/indicators` | GET | Stored indicators (filter by `type`) |
| `/api/metrics` | GET | SOAR, threat, and indicator metrics |
| `/api/summary` | GET | Everything the dashboard needs in one call |

## Configuration

| Variable | Default | Purpose |
|----------|---------|---------|
| `CYBERSENTINEL_API_KEY` | *(unset)* | If set, every `/api/*` request must send it in the `X-API-Key` header. **Always set this for any non-local deployment.** |
| `CYBERSENTINEL_DB` | `data/cybersentinel.db` | SQLite database path — mount a volume here in Docker |

For an API-key-protected deployment, point the dashboard at your key once per browser: `localStorage.setItem('cybersentinel_api_key', '<key>')`.

## How the pieces fit

| Module | Description |
|--------|-------------|
| `cybersentinel/threat_detector.py` | Isolation Forest anomaly detection over flow features, with rule-based classification and calibrated severity. Optional LSTM when TensorFlow is installed. |
| `cybersentinel/network_monitor.py` | Rule-based scoring: blocklisted IPs, scan-sized packets, flood rates, attacks on vulnerable ports. Blocklist can be fed from stored OSINT IOCs. |
| `cybersentinel/osint_collector.py` | Live collection from abuse.ch feeds (Feodo Tracker, SSLBL, URLhaus), IOC extraction from text, enrichment. |
| `cybersentinel/soar_engine.py` | Incident management, playbook selection (DDoS / malware / phishing / generic), dependency-ordered action execution, metrics. |
| `cybersentinel/api.py` | FastAPI service tying it together, with API-key auth and OpenAPI docs. |
| `cybersentinel/storage.py` | Zero-dependency SQLite persistence for threats, incidents, IOCs. |
| `dashboard/` | Web UI; auto-detects the API and renders live data, falls back to demo data when opened statically. |

## Tests

```bash
python -m pytest  # 29 tests: modules + API (auth, persistence, incident lifecycle)
```

CI runs the suite on Python 3.10 and 3.12 plus a Docker build on every push.

## Deployment notes & current limitations

Honest scope, so you know exactly what you're deploying:

- **Real:** the ML pipeline, live OSINT collection, IOC storage feeding the monitor blocklist, incident lifecycle with persisted state, playbook orchestration, API-key auth, the full-stack dashboard.
- **Simulated:** the default traffic source (a generator, so it runs without capture privileges) and the SOAR integration layer (firewall/EDR/email actions are logged, not executed). Both have clean seams: feed `POST /api/detect` real flow records from your collector, and replace `SOAREngine.execute_action()` with calls to your firewall/EDR APIs.
- **Before exposing beyond localhost:** set `CYBERSENTINEL_API_KEY`, put it behind TLS (reverse proxy), and back up the SQLite volume. For multi-user or high-volume deployments you'd want Postgres, role-based access, and rate limiting — contributions welcome.

## License

MIT — see [LICENSE](LICENSE).
