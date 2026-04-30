"""
Collector Module - Real-time dark web and clearnet threat data collection.
Scrapes through Tor for .onion sites and directly for clearnet threat feeds.
"""
import os, sys, time, random, hashlib, re, logging
from datetime import datetime
from urllib.parse import urljoin, urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import (
    DEMO_MODE, TOR_SOCKS_HOST, TOR_SOCKS_PORT,
    REQUEST_TIMEOUT, CRAWL_DELAY, MAX_RETRIES, USER_AGENT, MAX_PAGES_PER_SOURCE
)

import requests
from bs4 import BeautifulSoup

log = logging.getLogger("collector")


class DarkWebCollector:
    """Real-time collector: Tor-routed .onion scraping + clearnet threat feeds."""

    def __init__(self):
        self.demo_mode = DEMO_MODE
        self.tor_session = self._make_tor_session()
        self.clear_session = requests.Session()
        self.clear_session.headers.update({"User-Agent": USER_AGENT})

    # ─── Tor session ─────────────────────────────────────────────

    def _make_tor_session(self):
        s = requests.Session()
        s.proxies = {
            "http":  f"socks5h://{TOR_SOCKS_HOST}:{TOR_SOCKS_PORT}",
            "https": f"socks5h://{TOR_SOCKS_HOST}:{TOR_SOCKS_PORT}",
        }
        s.headers.update({"User-Agent": USER_AGENT})
        return s

    def check_tor(self):
        """Verify Tor connectivity by checking torproject API."""
        try:
            r = self.tor_session.get(
                "https://check.torproject.org/api/ip", timeout=15
            )
            data = r.json()
            is_tor = data.get("IsTor", False)
            ip = data.get("IP", "unknown")
            return is_tor, ip
        except Exception as e:
            return False, str(e)

    # ─── Core scraping ───────────────────────────────────────────

    def scrape_url(self, url, use_tor=None):
        """Scrape a single URL. Auto-detects .onion → Tor, else clearnet."""
        if use_tor is None:
            use_tor = ".onion" in url
        session = self.tor_session if use_tor else self.clear_session

        for attempt in range(MAX_RETRIES):
            try:
                r = session.get(url, timeout=REQUEST_TIMEOUT)
                r.raise_for_status()
                return {
                    "url": url,
                    "status_code": r.status_code,
                    "content": r.text,
                    "content_length": len(r.text),
                    "scraped_at": datetime.utcnow().isoformat(),
                    "via_tor": use_tor,
                    "success": True,
                }
            except Exception as e:
                log.warning(f"Attempt {attempt+1}/{MAX_RETRIES} failed for {url}: {e}")
                if attempt < MAX_RETRIES - 1:
                    time.sleep(CRAWL_DELAY * (attempt + 1))
        return {"url": url, "content": "", "success": False, "error": "Max retries exceeded"}

    def crawl_source(self, base_url, max_pages=None):
        """Crawl a source: fetch base page, discover links, scrape them."""
        max_pages = max_pages or MAX_PAGES_PER_SOURCE
        results = []
        visited = set()
        to_visit = [base_url]
        use_tor = ".onion" in base_url

        while to_visit and len(visited) < max_pages:
            url = to_visit.pop(0)
            if url in visited:
                continue
            visited.add(url)

            log.info(f"Scraping: {url}")
            page = self.scrape_url(url, use_tor=use_tor)
            if page["success"]:
                results.append(page)
                # Discover internal links
                new_links = self._extract_links(page["content"], base_url)
                for link in new_links:
                    if link not in visited:
                        to_visit.append(link)

            time.sleep(CRAWL_DELAY)

        return results

    def _extract_links(self, html, base_url):
        """Extract internal links from HTML page."""
        links = []
        try:
            soup = BeautifulSoup(html, "html.parser")
            base_domain = urlparse(base_url).netloc
            for a in soup.find_all("a", href=True):
                href = a["href"]
                full = urljoin(base_url, href)
                if urlparse(full).netloc == base_domain:
                    links.append(full)
        except Exception:
            pass
        return list(set(links))[:50]

    # ─── Clearnet Threat Feeds (real, legal, public) ─────────────

    def fetch_abuse_ch_urlhaus(self):
        """Fetch recent malicious URLs from URLhaus (abuse.ch) — free API."""
        try:
            r = self.clear_session.post(
                "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/50/",
                timeout=20
            )
            data = r.json()
            threats = []
            for entry in data.get("urls", [])[:50]:
                threats.append({
                    "title": f"Malware URL: {entry.get('url', 'N/A')[:80]}",
                    "description": (
                        f"Malicious URL reported to URLhaus. "
                        f"Threat: {entry.get('threat', 'unknown')}. "
                        f"Tags: {', '.join(entry.get('tags', []) or ['none'])}. "
                        f"Status: {entry.get('url_status', 'unknown')}."
                    ),
                    "category": "malware",
                    "severity": "high",
                    "source": "URLhaus (abuse.ch)",
                    "source_url": entry.get("url", ""),
                    "raw_content": (
                        f"malware url {entry.get('url', '')} "
                        f"threat {entry.get('threat', '')} "
                        f"tags {' '.join(entry.get('tags', []) or [])} "
                        f"host {entry.get('host', '')} "
                        f"payload {entry.get('payload', '')}"
                    ),
                    "extracted_urls": [entry.get("url", "")],
                    "keywords_matched": ["malware"],
                    "ml_classification": "malware",
                    "ml_confidence": 0.95,
                    "status": "new",
                })
            return {"success": True, "source": "URLhaus", "threats": threats}
        except Exception as e:
            return {"success": False, "source": "URLhaus", "error": str(e)}

    def fetch_abuse_ch_feodo(self):
        """Fetch Feodo Tracker C2 IPs (banking trojans) — abuse.ch."""
        try:
            r = self.clear_session.get(
                "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
                timeout=20
            )
            lines = [l.strip() for l in r.text.splitlines()
                     if l.strip() and not l.startswith("#")]
            threats = []
            for ip in lines[:30]:
                threats.append({
                    "title": f"Feodo C2 Server: {ip}",
                    "description": f"Command & Control server IP {ip} associated with banking trojans (Dridex, Emotet, TrickBot, QakBot).",
                    "category": "malware",
                    "severity": "critical",
                    "source": "FeodoTracker (abuse.ch)",
                    "source_url": f"https://feodotracker.abuse.ch/browse/host/{ip}/",
                    "raw_content": f"c2 server command and control botnet trojan {ip} malware backdoor",
                    "extracted_urls": [],
                    "keywords_matched": ["c2 server", "command and control", "botnet", "trojan", "malware"],
                    "ml_classification": "malware",
                    "ml_confidence": 0.97,
                    "status": "new",
                })
            return {"success": True, "source": "FeodoTracker", "threats": threats}
        except Exception as e:
            return {"success": False, "source": "FeodoTracker", "error": str(e)}

    def fetch_openphish(self):
        """Fetch active phishing URLs from OpenPhish (free feed)."""
        try:
            r = self.clear_session.get(
                "https://openphish.com/feed.txt", timeout=20
            )
            urls = [u.strip() for u in r.text.splitlines() if u.strip()][:30]
            threats = []
            for url in urls:
                domain = urlparse(url).netloc
                threats.append({
                    "title": f"Phishing URL: {domain}",
                    "description": f"Active phishing page detected at {url}. Likely harvesting credentials.",
                    "category": "phishing",
                    "severity": "high",
                    "source": "OpenPhish",
                    "source_url": url,
                    "raw_content": f"phishing page credential harvester {url} {domain} login page clone",
                    "extracted_urls": [url],
                    "keywords_matched": ["phishing page", "credential harvester", "login page clone"],
                    "ml_classification": "phishing",
                    "ml_confidence": 0.92,
                    "status": "new",
                })
            return {"success": True, "source": "OpenPhish", "threats": threats}
        except Exception as e:
            return {"success": False, "source": "OpenPhish", "error": str(e)}

    def fetch_blocklist_de(self):
        """Fetch attacker IPs from blocklist.de (brute-force, exploits)."""
        try:
            r = self.clear_session.get(
                "https://lists.blocklist.de/lists/all.txt", timeout=20
            )
            ips = [l.strip() for l in r.text.splitlines() if l.strip()][:30]
            threats = []
            for ip in ips:
                threats.append({
                    "title": f"Attacker IP: {ip}",
                    "description": f"IP {ip} flagged for brute-force attacks, exploit attempts, or port scanning.",
                    "category": "exploit",
                    "severity": "medium",
                    "source": "blocklist.de",
                    "source_url": f"https://www.blocklist.de/en/view.html?ip={ip}",
                    "raw_content": f"exploit vulnerability rce sql injection {ip} brute force",
                    "extracted_urls": [],
                    "keywords_matched": ["exploit", "vulnerability"],
                    "ml_classification": "exploit",
                    "ml_confidence": 0.80,
                    "status": "new",
                })
            return {"success": True, "source": "blocklist.de", "threats": threats}
        except Exception as e:
            return {"success": False, "source": "blocklist.de", "error": str(e)}

    def fetch_threatfox(self):
        """Fetch IOCs from ThreatFox (abuse.ch) — malware IOCs."""
        try:
            r = self.clear_session.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "get_iocs", "days": 1},
                timeout=20,
            )
            data = r.json()
            threats = []
            for entry in (data.get("data", []) or [])[:25]:
                ioc = entry.get("ioc", "")
                malware = entry.get("malware_printable", "Unknown")
                threat_type = entry.get("threat_type", "")
                tags = entry.get("tags", []) or []
                threats.append({
                    "title": f"ThreatFox IOC: {malware} - {ioc[:60]}",
                    "description": (
                        f"IOC linked to {malware}. Type: {threat_type}. "
                        f"Tags: {', '.join(tags) if tags else 'none'}. "
                        f"Confidence: {entry.get('confidence_level', 'N/A')}%."
                    ),
                    "category": "malware",
                    "severity": "high" if entry.get("confidence_level", 0) > 50 else "medium",
                    "source": "ThreatFox (abuse.ch)",
                    "source_url": entry.get("reference", ""),
                    "raw_content": f"malware ioc {malware} {ioc} {threat_type} {' '.join(tags)}",
                    "extracted_urls": [ioc] if "http" in ioc else [],
                    "keywords_matched": ["malware", "ioc"] + tags[:3],
                    "ml_classification": "malware",
                    "ml_confidence": (entry.get("confidence_level", 70) or 70) / 100,
                    "status": "new",
                })
            return {"success": True, "source": "ThreatFox", "threats": threats}
        except Exception as e:
            return {"success": False, "source": "ThreatFox", "error": str(e)}

    def fetch_malwarebazaar(self):
        """Fetch recent malware samples from MalwareBazaar (abuse.ch)."""
        try:
            r = self.clear_session.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_recent", "selector": "time"},
                timeout=20,
            )
            data = r.json()
            threats = []
            for entry in (data.get("data", []) or [])[:20]:
                sha256 = entry.get("sha256_hash", "")
                sig = entry.get("signature", "Unknown")
                fname = entry.get("file_name", "unknown")
                ftype = entry.get("file_type", "unknown")
                threats.append({
                    "title": f"Malware Sample: {sig} ({fname})",
                    "description": (
                        f"Malware sample '{fname}' (type: {ftype}) "
                        f"identified as {sig}. "
                        f"SHA256: {sha256[:32]}..."
                    ),
                    "category": "malware",
                    "severity": "high",
                    "source": "MalwareBazaar (abuse.ch)",
                    "source_url": f"https://bazaar.abuse.ch/sample/{sha256}/",
                    "raw_content": (
                        f"malware sample {sig} {fname} {ftype} sha256 {sha256} "
                        f"trojan backdoor {' '.join(entry.get('tags', []) or [])}"
                    ),
                    "extracted_urls": [],
                    "keywords_matched": ["malware", "trojan", sig.lower()] if sig else ["malware"],
                    "ml_classification": "malware",
                    "ml_confidence": 0.93,
                    "status": "new",
                })
            return {"success": True, "source": "MalwareBazaar", "threats": threats}
        except Exception as e:
            return {"success": False, "source": "MalwareBazaar", "error": str(e)}

    def fetch_cinsscore(self):
        """Fetch known attacker IPs from CINSscore."""
        try:
            r = self.clear_session.get(
                "https://cinsscore.com/list/ci-badguys.txt", timeout=20
            )
            ips = [l.strip() for l in r.text.splitlines() if l.strip() and not l.startswith("#")][:25]
            threats = []
            for ip in ips:
                threats.append({
                    "title": f"CINS Threat IP: {ip}",
                    "description": f"IP {ip} identified as a known malicious host by CINSscore threat intelligence.",
                    "category": "exploit",
                    "severity": "medium",
                    "source": "CINSscore",
                    "source_url": f"https://cinsscore.com/#/detail/{ip}",
                    "raw_content": f"attacker ip {ip} exploit scan brute force reconnaissance",
                    "extracted_urls": [],
                    "keywords_matched": ["exploit", "attacker", "reconnaissance"],
                    "ml_classification": "exploit",
                    "ml_confidence": 0.78,
                    "status": "new",
                })
            return {"success": True, "source": "CINSscore", "threats": threats}
        except Exception as e:
            return {"success": False, "source": "CINSscore", "error": str(e)}

    def fetch_all_feeds(self):
        """Fetch from all clearnet threat intelligence feeds."""
        all_threats = []
        results = {}
        for name, fetcher in [
            ("URLhaus", self.fetch_abuse_ch_urlhaus),
            ("FeodoTracker", self.fetch_abuse_ch_feodo),
            ("OpenPhish", self.fetch_openphish),
            ("blocklist.de", self.fetch_blocklist_de),
            ("ThreatFox", self.fetch_threatfox),
            ("MalwareBazaar", self.fetch_malwarebazaar),
            ("CINSscore", self.fetch_cinsscore),
        ]:
            log.info(f"Fetching feed: {name}")
            res = fetcher()
            results[name] = {"success": res["success"]}
            if res["success"]:
                all_threats.extend(res["threats"])
                results[name]["count"] = len(res["threats"])
            else:
                results[name]["error"] = res.get("error", "")
        return {"threats": all_threats, "feed_results": results}

    # ─── Demo mode (kept for fallback) ───────────────────────────

    def generate_demo_threats(self, count=20):
        templates = [self._d_leak, self._d_cred, self._d_malware, self._d_ransom]
        return [random.choice(templates)() for _ in range(count)]

    def _d_leak(self):
        c = random.choice(["TechCorp","GlobalBank","MediHealth","ShopFast"])
        n = random.randint(1000, 5000000)
        return {"title": f"{c} Database Dump — {n:,} Records", "description": f"Database from {c}.",
                "category": "data_leak", "severity": "critical" if n > 1000000 else "high",
                "source": "DemoFeed", "source_url": "", "raw_content": f"database dump data leak {c} exposed",
                "keywords_matched": ["database dump", "data leak"], "ml_classification": "data_leak",
                "ml_confidence": 0.9, "status": "new"}

    def _d_cred(self):
        s = random.choice(["Netflix","Spotify","Amazon","LinkedIn"])
        return {"title": f"{s} Combo List", "description": f"Credentials for {s}.",
                "category": "stolen_credentials", "severity": "high",
                "source": "DemoFeed", "source_url": "", "raw_content": f"password dump credential leak {s} combo list",
                "keywords_matched": ["password dump", "credential leak"], "ml_classification": "stolen_credentials",
                "ml_confidence": 0.88, "status": "new"}

    def _d_malware(self):
        m = random.choice(["ShadowRAT","CryptoStealer","DarkLoader"])
        return {"title": f"{m} — New RAT", "description": f"{m} malware for sale.",
                "category": "malware", "severity": "high",
                "source": "DemoFeed", "source_url": "", "raw_content": f"malware trojan rat keylogger {m}",
                "keywords_matched": ["malware", "trojan", "rat"], "ml_classification": "malware",
                "ml_confidence": 0.85, "status": "new"}

    def _d_ransom(self):
        g = random.choice(["LockBit 4.0","BlackCat","Cl0p"])
        return {"title": f"{g} Claims Victim", "description": f"{g} new leak.",
                "category": "ransomware", "severity": "critical",
                "source": "DemoFeed", "source_url": "", "raw_content": f"ransomware ransom {g} encrypted files bitcoin",
                "keywords_matched": ["ransomware", "ransom"], "ml_classification": "ransomware",
                "ml_confidence": 0.95, "status": "new"}
