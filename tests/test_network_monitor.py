from cybersentinel.network_monitor import NetworkMonitor


def make_monitor(tmp_path):
    return NetworkMonitor(report_dir=str(tmp_path))


def test_normal_traffic_scores_low(tmp_path):
    monitor = make_monitor(tmp_path)
    packet = {"src_ip": "192.168.1.50", "dst_ip": "8.8.8.8", "dst_port": 443, "size": 1200, "rate": 10}
    score, indicators = monitor.analyze_packet(packet)
    assert score < monitor.threat_threshold
    assert indicators == []


def test_malicious_ip_flagged(tmp_path):
    monitor = make_monitor(tmp_path)
    packet = {"src_ip": "185.220.101.42", "dst_ip": "192.168.1.25", "dst_port": 445, "size": 32, "rate": 5000}
    score, indicators = monitor.analyze_packet(packet)
    assert score >= monitor.threat_threshold
    assert "Known malicious IP" in indicators


def test_classification_rules(tmp_path):
    monitor = make_monitor(tmp_path)
    ddos = {"src_ip": "1.2.3.4", "rate": 9000, "size": 512}
    assert monitor.classify_threat(ddos, []) == "DDoS Attack"

    ssh = {"src_ip": "137.184.9.29", "dst_port": 22, "rate": 100, "size": 64}
    assert monitor.classify_threat(ssh, []) == "SSH Brute Force"

    scan = {"src_ip": "9.9.9.9", "size": 40, "rate": 2000}
    assert monitor.classify_threat(scan, []) == "Port Scanning"


def test_threat_handling_records_and_reports(tmp_path):
    monitor = make_monitor(tmp_path)
    packet = {"src_ip": "185.220.101.42", "dst_ip": "192.168.1.25", "dst_port": 445, "size": 32, "rate": 5000}
    score, indicators = monitor.analyze_packet(packet)
    threat = monitor.handle_threat_detection(packet, score, indicators)

    assert threat["threat_id"] == "NET0001"
    assert monitor.stats["threats_detected"] == 1

    report = monitor.generate_summary_report()
    assert report["monitoring_session"]["threats_detected"] == 1
    assert len(list(tmp_path.glob("network_report_*.json"))) == 1


def test_custom_blocklist(tmp_path):
    monitor = NetworkMonitor(malicious_ips={"10.0.0.99"}, report_dir=str(tmp_path))
    score, indicators = monitor.analyze_packet({"src_ip": "10.0.0.99", "size": 500, "rate": 10})
    assert "Known malicious IP" in indicators
