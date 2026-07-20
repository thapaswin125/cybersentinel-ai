import pytest
from fastapi.testclient import TestClient

import cybersentinel.api as api_module
from cybersentinel.api import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DB", str(tmp_path / "test.db"))
    monkeypatch.delenv("CYBERSENTINEL_API_KEY", raising=False)
    with TestClient(app) as test_client:
        yield test_client


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body


def test_detect_persists_threats(client):
    response = client.post("/api/detect", json={"flows": []})
    assert response.status_code == 200
    body = response.json()
    assert body["flows_scored"] > 0

    listed = client.get("/api/threats").json()["threats"]
    assert len(listed) == len(body["threats"])


def test_detect_with_explicit_flows(client):
    attack_flow = {
        "packet_size": 32,
        "protocol_type": 1,
        "duration": 500,
        "src_bytes": 90000,
        "dst_bytes": 10,
        "flow_duration": 600,
        "inter_packet_time": 0.0001,
        "packet_rate": 8000,
        "src_ip": "203.0.113.66",
        "dst_ip": "10.0.0.5",
    }
    response = client.post("/api/detect", json={"flows": [attack_flow] * 3})
    assert response.status_code == 200
    assert response.json()["flows_scored"] == 3


def test_incident_lifecycle(client):
    response = client.post(
        "/api/incidents",
        json={
            "title": "DDoS on web tier",
            "severity": "High",
            "source_ip": "198.51.100.7",
            "attack_type": "ddos",
            "auto_respond": True,
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["incident"]["playbook"] == "ddos_response"
    assert body["execution"]["status"] == "Success"
    assert body["incident"]["status"] == "Contained"

    incidents = client.get("/api/incidents").json()["incidents"]
    assert any(i["id"] == body["incident"]["id"] for i in incidents)


def test_summary_shape(client):
    client.post("/api/detect", json={"flows": []})
    summary = client.get("/api/summary").json()
    assert "stats" in summary and "recent_threats" in summary and "incidents" in summary
    assert summary["stats"]["active_threats"] >= 0


def test_metrics(client):
    metrics = client.get("/api/metrics").json()
    assert "soar" in metrics and "threats" in metrics and "indicators" in metrics


def test_api_key_enforcement(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERSENTINEL_DB", str(tmp_path / "auth.db"))
    monkeypatch.setenv("CYBERSENTINEL_API_KEY", "secret123")
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200  # health is public
        assert client.get("/api/threats").status_code == 401
        assert (
            client.get("/api/threats", headers={"X-API-Key": "wrong"}).status_code == 401
        )
        assert (
            client.get("/api/threats", headers={"X-API-Key": "secret123"}).status_code
            == 200
        )


def test_dashboard_served(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "CyberSentinel" in response.text
