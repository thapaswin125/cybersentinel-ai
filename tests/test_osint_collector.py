from cybersentinel.osint_collector import OSINTCollector


def make_collector(tmp_path):
    return OSINTCollector(feeds=[], report_dir=str(tmp_path))


def test_detect_indicator_types(tmp_path):
    collector = make_collector(tmp_path)
    assert collector.detect_indicator_type("192.168.1.1") == "ip"
    assert collector.detect_indicator_type("evil-domain.com") == "domain"
    assert collector.detect_indicator_type("https://bad.example/payload.exe") == "url"
    assert collector.detect_indicator_type("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert collector.detect_indicator_type("a" * 64) == "sha256"
    assert collector.detect_indicator_type("not an indicator!!") is None


def test_parse_feed_content_skips_comments(tmp_path):
    collector = make_collector(tmp_path)
    content = "# comment line\n\n1.2.3.4\n5.6.7.8\n# another\n"
    indicators = collector.parse_feed_content(content, "https://feodotracker.abuse.ch/x.txt")
    assert [i["value"] for i in indicators] == ["1.2.3.4", "5.6.7.8"]
    assert all(i["type"] == "ip" for i in indicators)
    assert all(i["confidence"] == 0.9 for i in indicators)  # abuse.ch is trusted
    assert "botnet" in indicators[0]["tags"]


def test_extract_iocs_from_text(tmp_path):
    collector = make_collector(tmp_path)
    text = (
        "New campaign from 203.0.113.7 hosting at https://malware-drop.example/x "
        "hash d41d8cd98f00b204e9800998ecf8427e"
    )
    iocs = collector.extract_iocs_from_text(text)
    values = {(i["type"], i["value"]) for i in iocs}
    assert ("ip", "203.0.113.7") in values
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in values
    assert any(t == "url" for t, _ in values)


def test_enrichment_and_report(tmp_path):
    collector = make_collector(tmp_path)
    indicators = collector.parse_feed_content("1.2.3.4\n", "https://sslbl.abuse.ch/x.txt")
    enriched = collector.enrich_indicators(indicators)

    assert enriched[0]["reputation_score"] > 0.5
    assert "Malware" in enriched[0]["threat_categories"] or "Botnet" in enriched[0]["threat_categories"]

    report = collector.generate_report(enriched, save=True)
    assert report["total_indicators"] == 1
    assert report["indicator_types"] == {"ip": 1}
    assert len(list(tmp_path.glob("osint_report_*.json"))) == 1


def test_collect_with_no_feeds_returns_empty(tmp_path):
    collector = make_collector(tmp_path)
    assert collector.collect_threat_feeds() == []
