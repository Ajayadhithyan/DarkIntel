"""
Dark Web Threat Intelligence Platform - Main Flask Application
Real-time mode with background scheduler and live threat feeds.
"""
import os, sys, json, logging
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import (FLASK_HOST, FLASK_PORT, FLASK_DEBUG, SECRET_KEY,
                    THREAT_CATEGORIES, DEMO_MODE, SCHEDULER_INTERVAL_MINUTES,
                    SCHEDULER_AUTO_START)
from modules.storage import (
    init_database, insert_threat, get_threats, get_threat_by_id,
    update_threat_status, get_threat_count, get_dashboard_stats,
    insert_source, get_sources, insert_alert, get_alerts,
    mark_alert_read, mark_all_alerts_read, clear_all_alerts, delete_alert,
    search_threats, export_threats_csv, export_threats_json, export_iocs
)
from modules.collector import DarkWebCollector
from modules.processor import DataProcessor
from modules.analyzer import ThreatAnalyzer
from modules.risk_scorer import RiskScorer
from modules.alerts import AlertSystem
from modules.scheduler import ThreatScheduler
from modules.response import ThreatResponder
from modules.enrichment import ThreatEnricher
from modules.mitre import map_threat_to_attack, get_attack_summary

# ─── Logging ─────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("app")

app = Flask(__name__)
app.secret_key = SECRET_KEY

# ─── Initialize modules ─────────────────────────────────────────
collector = DarkWebCollector()
processor = DataProcessor()
analyzer = ThreatAnalyzer()
risk_scorer = RiskScorer()
alert_system = AlertSystem()
responder = ThreatResponder()
enricher = ThreatEnricher()

scheduler = ThreatScheduler(
    collector=collector,
    processor=processor,
    analyzer=analyzer,
    risk_scorer=risk_scorer,
    alert_system=alert_system,
    storage_funcs={
        "insert_threat": insert_threat,
        "insert_alert": insert_alert,
        "get_sources": get_sources,
    },
    interval_minutes=SCHEDULER_INTERVAL_MINUTES,
)


# ─── Page Routes ─────────────────────────────────────────────────

@app.route("/")
def dashboard():
    stats = get_dashboard_stats()
    recent = get_threats(limit=10)
    return render_template("dashboard.html", stats=stats, recent=recent,
                           categories=THREAT_CATEGORIES)

@app.route("/threats")
def threats_page():
    cat = request.args.get("category")
    sev = request.args.get("severity")
    status = request.args.get("status")
    page = int(request.args.get("page", 1))
    per_page = 25
    items = get_threats(limit=per_page, offset=(page - 1) * per_page,
                        category=cat, severity=sev, status=status)
    total = get_threat_count(category=cat)
    return render_template("threats.html", threats=items, total=total,
                           page=page, per_page=per_page,
                           category=cat, severity=sev, status=status,
                           categories=THREAT_CATEGORIES)

@app.route("/threat/<threat_id>")
def threat_detail(threat_id):
    t = get_threat_by_id(threat_id)
    if not t:
        return redirect(url_for("threats_page"))
    return render_template("threat_detail.html", threat=t)

@app.route("/alerts")
def alerts_page():
    items = get_alerts(limit=100)
    return render_template("alerts.html", alerts=items)

@app.route("/sources")
def sources_page():
    items = get_sources()
    return render_template("sources.html", sources=items)

@app.route("/settings")
def settings_page():
    return render_template("settings.html", demo_mode=DEMO_MODE,
                           scheduler=scheduler)


# ─── API Endpoints ───────────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    return jsonify(get_dashboard_stats())

@app.route("/api/threats")
def api_threats():
    cat = request.args.get("category")
    sev = request.args.get("severity")
    items = get_threats(limit=50, category=cat, severity=sev)
    return jsonify(items)

@app.route("/api/threat/<threat_id>/status", methods=["POST"])
def api_update_status(threat_id):
    data = request.get_json()
    update_threat_status(threat_id, data.get("status", "new"))
    return jsonify({"success": True})

@app.route("/api/alerts/read/<alert_id>", methods=["POST"])
def api_mark_read(alert_id):
    mark_alert_read(alert_id)
    return jsonify({"success": True})

@app.route("/api/alerts/read-all", methods=["POST"])
def api_mark_all_read():
    mark_all_alerts_read()
    return jsonify({"success": True})

@app.route("/api/source", methods=["POST"])
def api_add_source():
    data = request.get_json()
    sid = insert_source(data)
    return jsonify({"success": True, "id": sid})


# ─── Real-time Scan Endpoints ───────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def api_run_scan():
    """Trigger a real-time scan: fetch all live threat feeds now."""
    result = scheduler.run_manual()
    return jsonify({"success": True, "message": result.get("status", "Scan triggered")})

@app.route("/api/scan/feeds", methods=["POST"])
def api_scan_feeds():
    """Fetch all threat feeds synchronously and return results."""
    feed_data = collector.fetch_all_feeds()
    threats = feed_data.get("threats", [])
    ingested = 0
    for t in threats:
        ingested += _ingest_threat(t)
    return jsonify({
        "success": True,
        "ingested": ingested,
        "feeds": feed_data.get("feed_results", {}),
    })

@app.route("/api/scan/url", methods=["POST"])
def api_scan_url():
    """Scrape a specific URL and process it."""
    data = request.get_json()
    url = data.get("url", "")
    if not url:
        return jsonify({"success": False, "error": "No URL provided"}), 400

    page = collector.scrape_url(url)
    if not page.get("success"):
        return jsonify({"success": False, "error": page.get("error", "Scrape failed")}), 500

    processed = processor.process(page["content"], url)
    analysis = analyzer.analyze(processed)
    risk = risk_scorer.score({
        "severity": analysis["severity"],
        "category": analysis["category"],
        "stats": processed["stats"],
    })

    record = {
        "title": f"Manual scan: {url[:60]}",
        "description": f"Manual scan of {url}. Found {processed['stats']['keyword_count']} keywords, "
                       f"{processed['stats']['email_count']} emails, "
                       f"{processed['stats']['credential_count']} credentials.",
        "category": analysis["category"],
        "severity": analysis["severity"],
        "risk_score": risk["risk_score"],
        "source": "Manual Scan",
        "source_url": url,
        "raw_content": page["content"][:5000],
        "extracted_emails": processed["extracted_emails"],
        "extracted_credentials": processed["extracted_credentials"],
        "extracted_urls": processed["extracted_urls"],
        "keywords_matched": processed["keywords_matched"],
        "ml_classification": analysis.get("ml_classification", ""),
        "ml_confidence": analysis.get("ml_confidence", 0),
        "status": "new",
    }

    if processed["stats"]["keyword_count"] > 0 or processed["stats"]["credential_count"] > 0:
        tid = insert_threat(record)
        record["id"] = tid
        alert = alert_system.check_and_alert(record, risk)
        if alert:
            alert["threat_id"] = tid
            insert_alert(alert)

    return jsonify({
        "success": True,
        "threat_found": processed["stats"]["keyword_count"] > 0,
        "analysis": {
            "category": analysis["category"],
            "severity": analysis["severity"],
            "risk_score": risk["risk_score"],
            "stats": processed["stats"],
            "keywords": processed["keywords_matched"],
        },
    })

@app.route("/api/tor/status")
def api_tor_status():
    """Check Tor connectivity."""
    is_tor, ip = collector.check_tor()
    return jsonify({"connected": is_tor, "ip": ip})

@app.route("/api/scheduler/status")
def api_scheduler_status():
    """Get scheduler status."""
    return jsonify({
        "running": scheduler._running,
        "last_run": scheduler.last_run,
        "last_result": scheduler.last_result,
        "interval_minutes": SCHEDULER_INTERVAL_MINUTES,
    })


# ─── Threat Response Endpoints ───────────────────────────────

@app.route("/api/response/investigate/<ip>")
def api_investigate_ip(ip):
    """Run full investigation on an IP."""
    result = responder.full_investigate(ip)
    return jsonify(result)

@app.route("/api/response/block/<ip>", methods=["POST"])
def api_block_ip(ip):
    """Block IP in Windows Firewall."""
    result = responder.block_ip_firewall(ip)
    return jsonify(result)

@app.route("/api/response/unblock/<ip>", methods=["POST"])
def api_unblock_ip(ip):
    """Remove firewall block for an IP."""
    result = responder.unblock_ip_firewall(ip)
    return jsonify(result)

@app.route("/api/response/connections")
def api_active_connections():
    """Get all active TCP connections."""
    result = responder.get_active_connections()
    return jsonify(result)

@app.route("/api/alerts/test/email", methods=["POST"])
def api_test_email():
    ok = alert_system.test_email()
    return jsonify({"success": ok})

@app.route("/api/alerts/test/telegram", methods=["POST"])
def api_test_telegram():
    ok = alert_system.test_telegram()
    return jsonify({"success": ok})

@app.route("/api/alerts/clear", methods=["POST"])
def api_clear_alerts():
    """Delete all alerts."""
    count = clear_all_alerts()
    return jsonify({"success": True, "deleted": count})

@app.route("/api/alerts/delete/<alert_id>", methods=["POST"])
def api_delete_alert(alert_id):
    """Delete a single alert."""
    delete_alert(alert_id)
    return jsonify({"success": True})


# --- Search & Export Endpoints ---

@app.route("/api/search")
def api_search():
    """Full-text search across threats."""
    q = request.args.get("q", "").strip()
    if not q:
        return jsonify({"results": [], "error": "No query provided"})
    results = search_threats(q)
    return jsonify({"results": results, "count": len(results), "query": q})

@app.route("/api/export/csv")
def api_export_csv():
    """Export all threats as CSV."""
    csv_data = export_threats_csv()
    from flask import Response
    return Response(csv_data, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment;filename=darkintel_threats.csv"})

@app.route("/api/export/json")
def api_export_json():
    """Export all threats as JSON."""
    json_data = export_threats_json()
    from flask import Response
    return Response(json_data, mimetype="application/json",
                    headers={"Content-Disposition": "attachment;filename=darkintel_threats.json"})

@app.route("/api/export/iocs")
def api_export_iocs():
    """Export IOCs (IPs + URLs) as plain text."""
    ioc_data = export_iocs()
    from flask import Response
    return Response(ioc_data, mimetype="text/plain",
                    headers={"Content-Disposition": "attachment;filename=darkintel_iocs.txt"})


# --- MITRE ATT&CK Endpoints ---

@app.route("/api/mitre/attack")
def api_mitre_attack():
    """Get MITRE ATT&CK mapping for all threats."""
    stats = get_dashboard_stats()
    summary = get_attack_summary(stats["by_category"])
    return jsonify(summary)

@app.route("/api/mitre/threat/<threat_id>")
def api_mitre_threat(threat_id):
    """Get MITRE mapping for a specific threat."""
    threat = get_threat_by_id(threat_id)
    if not threat:
        return jsonify({"error": "Not found"}), 404
    techniques = map_threat_to_attack(threat.get("category", ""))
    return jsonify({"threat_id": threat_id, "category": threat.get("category"), "techniques": techniques})


# --- GeoIP Enrichment Endpoints ---

@app.route("/api/enrich/<ip>")
def api_enrich_ip(ip):
    """Enrich an IP with GeoIP data."""
    result = enricher.enrich_ip(ip)
    return jsonify(result)


# ─── Helpers ─────────────────────────────────────────────────────

def _ingest_threat(t):
    """Ingest a single threat through the full pipeline."""
    import re as _re
    try:
        processed = processor.process(t.get("raw_content", ""), t.get("source", "feed"))
        analysis = analyzer.analyze(processed)
        risk = risk_scorer.score({
            "severity": t.get("severity", analysis["severity"]),
            "category": t.get("category", analysis["category"]),
            "stats": processed.get("stats", {}),
        })

        category = t.get("category", analysis["category"])
        mitre = map_threat_to_attack(category)

        # GeoIP enrichment for IPs
        geo = {}
        ip_match = _re.search(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
                              t.get("title", "") + " " + t.get("raw_content", ""))
        if ip_match:
            try:
                geo = enricher._geoip_lookup(ip_match.group())
            except Exception:
                pass

        record = {
            "title": t.get("title", "Unknown"),
            "description": t.get("description", ""),
            "category": category,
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
            "mitre_techniques": [{"id": m["id"], "technique": m["technique"]} for m in mitre],
            "geo": geo,
            "status": "new",
        }
        tid = insert_threat(record)
        record["id"] = tid
        alert = alert_system.check_and_alert(record, risk)
        if alert:
            alert["threat_id"] = tid
            insert_alert(alert)
        return 1
    except Exception as e:
        log.error(f"Ingest failed: {e}")
        return 0


def seed_initial_sources():
    """Seed clearnet threat feed sources on first run."""
    sources = get_sources()
    if not sources:
        log.info("[*] Seeding threat feed sources...")
        feeds = [
            {"name": "URLhaus (abuse.ch)", "url": "https://urlhaus-api.abuse.ch",
             "source_type": "threat_feed", "reliability_score": 0.95},
            {"name": "FeodoTracker (abuse.ch)", "url": "https://feodotracker.abuse.ch",
             "source_type": "threat_feed", "reliability_score": 0.95},
            {"name": "OpenPhish", "url": "https://openphish.com",
             "source_type": "threat_feed", "reliability_score": 0.85},
            {"name": "blocklist.de", "url": "https://lists.blocklist.de",
             "source_type": "threat_feed", "reliability_score": 0.80},
            {"name": "ThreatFox (abuse.ch)", "url": "https://threatfox-api.abuse.ch",
             "source_type": "threat_feed", "reliability_score": 0.93},
            {"name": "MalwareBazaar (abuse.ch)", "url": "https://mb-api.abuse.ch",
             "source_type": "threat_feed", "reliability_score": 0.92},
            {"name": "CINSscore", "url": "https://cinsscore.com",
             "source_type": "threat_feed", "reliability_score": 0.75},
        ]
        for f in feeds:
            insert_source(f)


# ─── Main ────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  Dark Web Threat Intelligence Platform - LIVE MODE")
    print("=" * 60)

    init_database()

    # Train ML model if not present
    ml_path = os.path.join("ml", "threat_model.pkl")
    if not os.path.exists(ml_path):
        try:
            from ml.classifier import train_model
            train_model()
        except Exception as e:
            log.warning(f"ML training skipped: {e}")

    seed_initial_sources()

    # Start background scheduler
    if SCHEDULER_AUTO_START:
        log.info(f"[*] Starting scheduler (every {SCHEDULER_INTERVAL_MINUTES} min)...")
        scheduler.start()

    # Check Tor
    is_tor, tor_info = collector.check_tor()
    if is_tor:
        log.info(f"[+] Tor connected! IP: {tor_info}")
    else:
        log.warning(f"[!] Tor NOT connected: {tor_info}")
        log.warning("[!] .onion scraping disabled. Clearnet feeds will still work.")

    log.info(f"[*] Server starting at http://{FLASK_HOST}:{FLASK_PORT}")
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
