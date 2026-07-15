import pandas as pd
import pytest

from cybersentinel.threat_detector import (
    FEATURE_COLUMNS,
    ThreatDetectionEngine,
    generate_sample_traffic,
)


@pytest.fixture
def traffic():
    return generate_sample_traffic(n_normal=200, n_attacks=10, seed=1)


def test_untrained_engine_raises(traffic):
    detector = ThreatDetectionEngine()
    with pytest.raises(RuntimeError):
        detector.detect_anomalies(traffic)


def test_train_and_detect_flags_attacks(traffic):
    detector = ThreatDetectionEngine()
    assert detector.train(traffic.iloc[:200])

    threats = detector.detect_anomalies(traffic)
    assert threats, "expected at least one detected anomaly"

    # All injected attacks come from 185.220.101.x; most should be flagged
    flagged_attack_ips = {
        t["source_ip"] for t in threats if str(t["source_ip"]).startswith("185.220.101.")
    }
    assert len(flagged_attack_ips) >= 5

    for threat in threats:
        assert 0.0 <= threat["confidence"] <= 1.0
        assert threat["severity"] in {"Low", "Medium", "High", "Critical"}


def test_missing_feature_columns_rejected():
    detector = ThreatDetectionEngine()
    bad_data = pd.DataFrame({"packet_size": [100, 200]})
    assert detector.train(bad_data) is False


def test_classify_threat_type_rules():
    detector = ThreatDetectionEngine()
    assert detector.classify_threat_type({"packet_rate": 5000}) == "DDoS Attack"
    assert (
        detector.classify_threat_type({"packet_size": 32, "duration": 400, "packet_rate": 10})
        == "Port Scanning"
    )
    assert detector.classify_threat_type({"payload": "malware beacon"}) == "Malware Communication"
    assert detector.classify_threat_type({}) == "Unknown Anomaly"


def test_model_save_and_load(tmp_path, traffic):
    detector = ThreatDetectionEngine()
    detector.train(traffic.iloc[:200])
    model_file = tmp_path / "model.pkl"
    assert detector.save_model(str(model_file))

    fresh = ThreatDetectionEngine()
    assert fresh.load_model(str(model_file))
    assert fresh.is_trained
    # Loaded model should score without retraining
    assert isinstance(fresh.detect_anomalies(traffic), list)


def test_sample_traffic_has_required_columns(traffic):
    for column in FEATURE_COLUMNS:
        assert column in traffic.columns
