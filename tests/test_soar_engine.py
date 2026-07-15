import pytest

from cybersentinel.soar_engine import PlaybookStatus, SOAREngine


@pytest.fixture
def soar():
    return SOAREngine(action_delay=0)


def test_create_incident_assigns_playbook(soar):
    incident = soar.create_incident(
        {"title": "DDoS", "severity": "High", "source_ip": "1.2.3.4", "attack_type": "ddos"}
    )
    assert incident.id.startswith("INC-")
    assert incident.assigned_playbook == "ddos_response"


def test_playbook_selection_rules(soar):
    cases = {
        "ddos": "ddos_response",
        "malware": "malware_containment",
        "botnet communication": "malware_containment",
        "phishing": "phishing_response",
        "network flooding": "ddos_response",
    }
    for attack_type, expected in cases.items():
        incident = soar.create_incident(
            {"title": "t", "severity": "High", "attack_type": attack_type}
        )
        assert incident.assigned_playbook == expected, attack_type

    # Unknown attack but high severity falls back to generic containment
    generic = soar.create_incident(
        {"title": "t", "severity": "Critical", "attack_type": "weird anomaly"}
    )
    assert generic.assigned_playbook == "generic_response"


@pytest.mark.asyncio
async def test_execute_playbook_success(soar):
    incident = soar.create_incident(
        {"title": "DDoS", "severity": "High", "source_ip": "1.2.3.4", "attack_type": "ddos"}
    )
    execution = await soar.execute_playbook(incident.id)

    assert execution["status"] == PlaybookStatus.SUCCESS
    assert execution["actions_completed"] == ["block_source_ip", "rate_limit_enable", "notify_soc"]
    assert soar.incidents[incident.id].status == "Contained"


@pytest.mark.asyncio
async def test_execute_playbook_unknown_incident(soar):
    with pytest.raises(ValueError):
        await soar.execute_playbook("INC-nonexistent")


@pytest.mark.asyncio
async def test_metrics_after_execution(soar):
    incident = soar.create_incident(
        {"title": "Malware", "severity": "Critical", "source_ip": "5.6.7.8", "attack_type": "malware"}
    )
    await soar.execute_playbook(incident.id)

    metrics = soar.get_metrics()
    assert metrics["total_incidents"] == 1
    assert metrics["total_executions"] == 1
    assert metrics["success_rate"] == 100.0
    assert metrics["average_response_time"] >= 0
