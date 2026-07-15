"""
CyberSentinel AI - OSINT Intelligence Collector
Collects indicators of compromise (IOCs) from public threat-intelligence
feeds (abuse.ch) and community sources, then enriches and reports on them.

The feed collection performs real HTTP requests; run it with network
access. Everything degrades gracefully when a feed is unreachable.
"""

import asyncio
import json
import logging
import re
import time
from datetime import datetime
from pathlib import Path

import aiohttp
import requests

logger = logging.getLogger(__name__)

# Public, no-auth threat intelligence feeds
DEFAULT_FEEDS = [
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "https://sslbl.abuse.ch/blacklist/sslipblacklist.txt",
    "https://urlhaus.abuse.ch/downloads/text/",
]

IP_PATTERN = r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
DOMAIN_PATTERN = r"[a-zA-Z0-9][a-zA-Z0-9-]{0,61}[a-zA-Z0-9]?\.[a-zA-Z]{2,}"
URL_PATTERN = r"https?://[^\s<>\"{}|\\^`\[\]]+"
HASH_PATTERNS = {
    "md5": r"[a-fA-F0-9]{32}",
    "sha1": r"[a-fA-F0-9]{40}",
    "sha256": r"[a-fA-F0-9]{64}",
}


class OSINTCollector:
    """Threat-intelligence collection engine."""

    def __init__(self, feeds=None, report_dir="reports", request_timeout=30):
        self.feeds = feeds if feeds is not None else list(DEFAULT_FEEDS)
        self.report_dir = Path(report_dir)
        self.request_timeout = request_timeout

        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "CyberSentinelAI/1.0 (+https://github.com/thapaswin125/cybersentinel-ai)"})

        self.threat_keywords = [
            "apt", "malware", "ransomware", "phishing", "data breach",
            "vulnerability", "exploit", "botnet", "ddos", "cyber attack",
        ]

    # ------------------------------------------------------------------
    # Feed collection
    # ------------------------------------------------------------------
    def collect_threat_feeds(self) -> list:
        """Download and parse all configured threat-intel feeds."""
        collected = []
        for feed_url in self.feeds:
            logger.info("Collecting from feed: %s", feed_url)
            try:
                response = self.session.get(feed_url, timeout=self.request_timeout)
                if response.status_code == 200:
                    collected.extend(self.parse_feed_content(response.text, feed_url))
                else:
                    logger.warning("Feed %s returned HTTP %d", feed_url, response.status_code)
            except requests.RequestException as exc:
                logger.error("Error collecting from %s: %s", feed_url, exc)
            time.sleep(1)  # be polite to feed providers
        return collected

    def parse_feed_content(self, content: str, source_url: str) -> list:
        indicators = []
        for line in content.strip().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            indicator_type = self.detect_indicator_type(line)
            if indicator_type:
                indicators.append(
                    {
                        "value": line,
                        "type": indicator_type,
                        "source": source_url,
                        "collected_at": datetime.now().isoformat(),
                        "confidence": self.calculate_feed_confidence(source_url),
                        "tags": self.extract_tags_from_source(source_url),
                    }
                )
        return indicators

    def detect_indicator_type(self, indicator: str):
        if re.fullmatch(IP_PATTERN, indicator):
            return "ip"
        if re.fullmatch(URL_PATTERN, indicator):
            return "url"
        if re.fullmatch(HASH_PATTERNS["sha256"], indicator):
            return "sha256"
        if re.fullmatch(HASH_PATTERNS["sha1"], indicator):
            return "sha1"
        if re.fullmatch(HASH_PATTERNS["md5"], indicator):
            return "md5"
        if re.fullmatch(DOMAIN_PATTERN, indicator):
            return "domain"
        return None

    def calculate_feed_confidence(self, source_url: str) -> float:
        trusted_sources = {
            "abuse.ch": 0.9,
            "virustotal.com": 0.85,
            "phishtank.com": 0.8,
        }
        for source, confidence in trusted_sources.items():
            if source in source_url:
                return confidence
        return 0.5

    def extract_tags_from_source(self, source_url: str) -> list:
        tags = []
        if "feodo" in source_url:
            tags.extend(["botnet", "banking-trojan"])
        elif "sslbl" in source_url:
            tags.extend(["malware", "c2-communication"])
        elif "urlhaus" in source_url:
            tags.extend(["malware-hosting", "payload-delivery"])
        return tags

    # ------------------------------------------------------------------
    # Community sources
    # ------------------------------------------------------------------
    async def collect_reddit_intelligence(self, keywords) -> list:
        """Extract IOCs mentioned in r/cybersecurity posts (public JSON API)."""
        indicators = []
        async with aiohttp.ClientSession(
            headers={"User-Agent": "CyberSentinelAI/1.0"}
        ) as session:
            for keyword in keywords:
                url = f"https://www.reddit.com/r/cybersecurity/search.json?q={keyword}&sort=new&limit=25"
                try:
                    async with session.get(url, timeout=aiohttp.ClientTimeout(total=self.request_timeout)) as response:
                        if response.status != 200:
                            logger.warning("Reddit search for %r returned HTTP %d", keyword, response.status)
                            continue
                        data = await response.json()
                except Exception as exc:
                    logger.error("Error collecting Reddit data for %r: %s", keyword, exc)
                    continue

                for post in data.get("data", {}).get("children", []):
                    post_data = post.get("data", {})
                    text = post_data.get("title", "") + " " + post_data.get("selftext", "")
                    for ioc in self.extract_iocs_from_text(text):
                        indicators.append(
                            {
                                "value": ioc["value"],
                                "type": ioc["type"],
                                "source": "Reddit r/cybersecurity",
                                "source_url": f"https://reddit.com{post_data.get('permalink', '')}",
                                "collected_at": datetime.now().isoformat(),
                                "confidence": 0.6,
                                "context": post_data.get("title", ""),
                                "tags": ["social-media", "community-report", keyword],
                            }
                        )
                await asyncio.sleep(2)  # rate limiting
        return indicators

    def extract_iocs_from_text(self, text: str) -> list:
        """Extract IPs, URLs, domains, and hashes from free text."""
        iocs = []

        ips = re.findall(rf"\b{IP_PATTERN}\b", text)
        iocs.extend({"value": ip, "type": "ip"} for ip in ips)

        urls = re.findall(URL_PATTERN, text)
        iocs.extend({"value": url, "type": "url"} for url in urls)

        for domain in re.findall(rf"\b{DOMAIN_PATTERN}\b", text):
            if domain in ips:
                continue
            if any(domain in url for url in urls):
                continue
            iocs.append({"value": domain, "type": "domain"})

        for hash_type, pattern in HASH_PATTERNS.items():
            iocs.extend(
                {"value": h, "type": hash_type} for h in re.findall(rf"\b{pattern}\b", text)
            )

        return iocs

    # ------------------------------------------------------------------
    # Enrichment and reporting
    # ------------------------------------------------------------------
    def enrich_indicators(self, indicators: list) -> list:
        enriched_indicators = []
        for indicator in indicators:
            enriched = dict(indicator)
            enriched["reputation_score"] = self.calculate_reputation_score(indicator)
            enriched["threat_categories"] = self.categorize_threat(indicator)
            enriched_indicators.append(enriched)
        return enriched_indicators

    def calculate_reputation_score(self, indicator: dict) -> float:
        base_score = 0.3
        source_confidence = indicator.get("confidence", 0.5)
        threat_tags = {"malware", "botnet", "phishing", "c2-communication"}
        tag_score = sum(0.1 for tag in indicator.get("tags", []) if tag in threat_tags)
        return round(min(1.0, base_score + source_confidence + tag_score), 2)

    def categorize_threat(self, indicator: dict) -> list:
        categories = []
        tags = set(indicator.get("tags", []))
        if tags & {"malware", "trojan", "virus", "malware-hosting"}:
            categories.append("Malware")
        if tags & {"botnet", "c2-communication"}:
            categories.append("Botnet")
        if tags & {"phishing", "credential-harvesting"}:
            categories.append("Phishing")
        if "ddos" in tags:
            categories.append("DDoS")
        return categories or ["Unknown"]

    def generate_report(self, indicators: list, save=True) -> dict:
        report = {
            "generated_at": datetime.now().isoformat(),
            "total_indicators": len(indicators),
            "indicator_types": {},
            "threat_categories": {},
            "top_sources": {},
            "indicators": indicators[:100],
        }

        for indicator in indicators:
            ioc_type = indicator.get("type", "unknown")
            report["indicator_types"][ioc_type] = report["indicator_types"].get(ioc_type, 0) + 1
            source = indicator.get("source", "Unknown")
            report["top_sources"][source] = report["top_sources"].get(source, 0) + 1
            for category in indicator.get("threat_categories", ["Unknown"]):
                report["threat_categories"][category] = report["threat_categories"].get(category, 0) + 1

        if save:
            self.report_dir.mkdir(parents=True, exist_ok=True)
            report_file = self.report_dir / f"osint_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            with open(report_file, "w") as f:
                json.dump(report, f, indent=2)
            logger.info("OSINT report saved: %s", report_file)

        return report


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    collector = OSINTCollector()

    print("=== CyberSentinel AI OSINT Collection ===\n")
    print("Collecting from threat intelligence feeds (requires internet)...")
    feed_indicators = collector.collect_threat_feeds()
    print(f"Collected {len(feed_indicators)} indicators from feeds")

    enriched = collector.enrich_indicators(feed_indicators)
    report = collector.generate_report(enriched)

    print(f"\nTotal indicators:  {report['total_indicators']}")
    print(f"Indicator types:   {report['indicator_types']}")
    print(f"Threat categories: {report['threat_categories']}")
