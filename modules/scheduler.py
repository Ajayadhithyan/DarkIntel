"""
Scheduler Module - Automated background scraping and feed ingestion.
Runs as a background thread inside the Flask app.
"""
import threading
import time
import logging
import os, sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

log = logging.getLogger("scheduler")

class ThreatScheduler:
    """Runs periodic threat feed fetching and source scraping in background."""

    def __init__(self, collector, processor, analyzer, risk_scorer, alert_system,
                 storage_funcs, interval_minutes=30):
        self.collector = collector
        self.processor = processor
        self.analyzer = analyzer
        self.risk_scorer = risk_scorer
        self.alert_system = alert_system
        self.storage = storage_funcs  # dict of storage functions
        self.interval = interval_minutes * 60
        self._thread = None
        self._running = False
        self.last_run = None
        self.last_result = {}

    def start(self):
        """Start the background scheduler thread."""
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        log.info(f"[Scheduler] Started. Running every {self.interval // 60} minutes.")

    def stop(self):
        self._running = False

    def _loop(self):
        """Main scheduler loop."""
        # Run once immediately on start
        self._run_cycle()
        while self._running:
            time.sleep(self.interval)
            if self._running:
                self._run_cycle()

    def _run_cycle(self):
        """One full scraping + ingestion cycle."""
        log.info("[Scheduler] Starting feed ingestion cycle...")
        try:
            result = self.collector.fetch_all_feeds()
            threats = result.get("threats", [])
            feed_results = result.get("feed_results", {})
            ingested = 0

            for t in threats:
                ingested += self._ingest_one(t)

            self.last_run = time.strftime("%Y-%m-%d %H:%M:%S")
            self.last_result = {
                "ingested": ingested,
                "feeds": feed_results,
                "timestamp": self.last_run,
            }
            log.info(f"[Scheduler] Cycle complete. Ingested {ingested} threats from feeds.")

            # Also scrape any active .onion sources
            sources = self.storage["get_sources"](active_only=True)
            for src in sources:
                url = src.get("url", "")
                if ".onion" in url:
                    self._scrape_source(src)

        except Exception as e:
            log.error(f"[Scheduler] Cycle failed: {e}")
            self.last_result = {"error": str(e), "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")}

    def _scrape_source(self, source):
        """Scrape a single .onion source and ingest findings."""
        log.info(f"[Scheduler] Scraping source: {source.get('name')}")
        try:
            pages = self.collector.crawl_source(source["url"], max_pages=10)
            found = 0
            for page in pages:
                if not page.get("success"):
                    continue
                processed = self.processor.process(page["content"], source.get("name", "unknown"))
                if processed["stats"]["keyword_count"] > 0 or processed["stats"]["credential_count"] > 0:
                    analysis = self.analyzer.analyze(processed)
                    risk = self.risk_scorer.score({
                        "severity": analysis["severity"],
                        "category": analysis["category"],
                        "stats": processed["stats"],
                        "source_reliability": source.get("reliability_score", 0.5),
                    })
                    record = {
                        "title": self._generate_title(processed, analysis, source),
                        "description": f"Scraped from {source.get('name')} at {page['url']}. "
                                       f"Found {processed['stats']['keyword_count']} threat keywords.",
                        "category": analysis["category"],
                        "severity": analysis["severity"],
                        "risk_score": risk["risk_score"],
                        "source": source.get("name", "unknown"),
                        "source_url": page["url"],
                        "raw_content": page["content"][:5000],
                        "extracted_emails": processed["extracted_emails"],
                        "extracted_credentials": processed["extracted_credentials"],
                        "extracted_urls": processed["extracted_urls"],
                        "keywords_matched": processed["keywords_matched"],
                        "ml_classification": analysis.get("ml_classification", ""),
                        "ml_confidence": analysis.get("ml_confidence", 0),
                        "status": "new",
                    }
                    tid = self.storage["insert_threat"](record)
                    record["id"] = tid
                    alert = self.alert_system.check_and_alert(record, risk)
                    if alert:
                        alert["threat_id"] = tid
                        self.storage["insert_alert"](alert)
                    found += 1
            log.info(f"[Scheduler] Source {source.get('name')}: {found} threats from {len(pages)} pages.")
        except Exception as e:
            log.error(f"[Scheduler] Source scrape failed: {e}")

    def _ingest_one(self, t):
        """Ingest a single threat through the full pipeline."""
        try:
            processed = self.processor.process(t.get("raw_content", ""), t.get("source", "feed"))
            analysis = self.analyzer.analyze(processed)
            risk = self.risk_scorer.score({
                "severity": t.get("severity", analysis["severity"]),
                "category": t.get("category", analysis["category"]),
                "stats": processed.get("stats", {}),
            })
            record = {
                "title": t.get("title", "Unknown"),
                "description": t.get("description", ""),
                "category": t.get("category", analysis["category"]),
                "severity": t.get("severity", analysis["severity"]),
                "risk_score": risk["risk_score"],
                "source": t.get("source", "feed"),
                "source_url": t.get("source_url", ""),
                "raw_content": t.get("raw_content", ""),
                "extracted_emails": t.get("extracted_emails", processed["extracted_emails"]),
                "extracted_credentials": t.get("extracted_credentials", processed["extracted_credentials"]),
                "extracted_urls": t.get("extracted_urls", processed["extracted_urls"]),
                "keywords_matched": t.get("keywords_matched", processed["keywords_matched"]),
                "ml_classification": t.get("ml_classification", analysis.get("ml_classification", "")),
                "ml_confidence": t.get("ml_confidence", analysis.get("ml_confidence", 0)),
                "status": "new",
            }
            tid = self.storage["insert_threat"](record)
            record["id"] = tid
            alert = self.alert_system.check_and_alert(record, risk)
            if alert:
                alert["threat_id"] = tid
                self.storage["insert_alert"](alert)
            return 1
        except Exception as e:
            log.error(f"[Scheduler] Ingest failed: {e}")
            return 0

    def _generate_title(self, processed, analysis, source):
        cat = analysis["category"].replace("_", " ").title()
        kw = processed["keywords_matched"][:3]
        kw_str = ", ".join(kw) if kw else "suspicious content"
        return f"{cat} detected on {source.get('name', 'unknown')} — {kw_str}"

    def run_manual(self):
        """Trigger a manual scraping cycle (called from API)."""
        t = threading.Thread(target=self._run_cycle, daemon=True)
        t.start()
        return {"status": "Scan started in background"}
