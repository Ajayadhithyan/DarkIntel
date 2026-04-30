"""
Storage Module - MongoDB operations for threat intelligence data.
"""

import json
import os
from datetime import datetime, timedelta
from bson import ObjectId

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pymongo import MongoClient, DESCENDING
from config import MONGO_URI, MONGO_DB_NAME


# ─── Connection ──────────────────────────────────────────────────

_client = None
_db = None


def get_db():
    """Get MongoDB database instance (lazy singleton)."""
    global _client, _db
    if _db is None:
        _client = MongoClient(MONGO_URI)
        _db = _client[MONGO_DB_NAME]
        _ensure_indexes()
    return _db


def _ensure_indexes():
    """Create indexes for performance."""
    db = _db
    db.threats.create_index([("created_at", DESCENDING)])
    db.threats.create_index("category")
    db.threats.create_index("severity")
    db.threats.create_index("status")
    db.threats.create_index("source_url")  # For deduplication
    db.threats.create_index([("title", "text"), ("description", "text"), ("raw_content", "text")])  # Full-text search
    db.alerts.create_index([("created_at", DESCENDING)])
    db.alerts.create_index("is_read")
    db.sources.create_index("url", unique=True)


def init_database():
    """Initialize MongoDB collections and indexes."""
    get_db()
    print("[+] MongoDB initialized successfully.")


def _serialize(doc):
    """Convert MongoDB document to JSON-safe dict."""
    if doc is None:
        return None
    doc = dict(doc)
    if "_id" in doc:
        doc["id"] = str(doc.pop("_id"))
    for k, v in doc.items():
        if isinstance(v, datetime):
            doc[k] = v.isoformat()
    return doc


# ─── Threat Operations ───────────────────────────────────────────

def insert_threat(threat_data):
    """Insert a new threat into MongoDB with deduplication."""
    db = get_db()
    source_url = threat_data.get("source_url", "")
    title = threat_data.get("title", "Unknown Threat")

    # Deduplication: check if threat with same source_url or title exists
    if source_url:
        existing = db.threats.find_one({"source_url": source_url})
        if existing:
            # Update last_seen instead of inserting duplicate
            db.threats.update_one(
                {"_id": existing["_id"]},
                {"$set": {"updated_at": datetime.utcnow(), "last_seen": datetime.utcnow()}},
            )
            return str(existing["_id"])
    elif title:
        existing = db.threats.find_one({"title": title, "source": threat_data.get("source", "")})
        if existing:
            db.threats.update_one(
                {"_id": existing["_id"]},
                {"$set": {"updated_at": datetime.utcnow(), "last_seen": datetime.utcnow()}},
            )
            return str(existing["_id"])

    doc = {
        "title": title,
        "description": threat_data.get("description", ""),
        "category": threat_data.get("category", "other"),
        "severity": threat_data.get("severity", "medium"),
        "risk_score": threat_data.get("risk_score", 0.0),
        "source": threat_data.get("source", "unknown"),
        "source_url": source_url,
        "raw_content": threat_data.get("raw_content", ""),
        "extracted_emails": threat_data.get("extracted_emails", []),
        "extracted_credentials": threat_data.get("extracted_credentials", []),
        "extracted_urls": threat_data.get("extracted_urls", []),
        "keywords_matched": threat_data.get("keywords_matched", []),
        "ml_classification": threat_data.get("ml_classification", ""),
        "ml_confidence": threat_data.get("ml_confidence", 0.0),
        "mitre_techniques": threat_data.get("mitre_techniques", []),
        "geo": threat_data.get("geo", {}),
        "status": threat_data.get("status", "new"),
        "created_at": datetime.utcnow(),
        "updated_at": datetime.utcnow(),
        "last_seen": datetime.utcnow(),
    }
    result = db.threats.insert_one(doc)
    return str(result.inserted_id)


def get_threats(limit=100, offset=0, category=None, severity=None, status=None):
    """Get threats with optional filtering."""
    db = get_db()
    query = {}
    if category:
        query["category"] = category
    if severity:
        query["severity"] = severity
    if status:
        query["status"] = status

    cursor = (
        db.threats.find(query)
        .sort("created_at", DESCENDING)
        .skip(offset)
        .limit(limit)
    )
    return [_serialize(doc) for doc in cursor]


def get_threat_by_id(threat_id):
    """Get a single threat by ID."""
    db = get_db()
    try:
        doc = db.threats.find_one({"_id": ObjectId(threat_id)})
    except Exception:
        return None
    return _serialize(doc)


def update_threat_status(threat_id, status):
    """Update threat status."""
    db = get_db()
    db.threats.update_one(
        {"_id": ObjectId(threat_id)},
        {"$set": {"status": status, "updated_at": datetime.utcnow()}},
    )


def get_threat_count(category=None):
    """Get total threat count, optionally filtered by category."""
    db = get_db()
    query = {}
    if category:
        query["category"] = category
    return db.threats.count_documents(query)


# ─── Statistics ──────────────────────────────────────────────────

def get_dashboard_stats():
    """Get aggregated statistics for the dashboard."""
    db = get_db()

    total_threats = db.threats.count_documents({})

    # By category
    pipeline_cat = [
        {"$group": {"_id": "$category", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
    ]
    by_category = {
        doc["_id"]: doc["count"] for doc in db.threats.aggregate(pipeline_cat)
    }

    # By severity
    pipeline_sev = [
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
    ]
    by_severity = {
        doc["_id"]: doc["count"] for doc in db.threats.aggregate(pipeline_sev)
    }

    # Recent threats (last 7 days)
    week_ago = datetime.utcnow() - timedelta(days=7)
    recent_count = db.threats.count_documents({"created_at": {"$gte": week_ago}})

    # Critical / High threats
    critical_high = db.threats.count_documents(
        {"severity": {"$in": ["critical", "high"]}}
    )

    # Average risk score
    avg_pipeline = [{"$group": {"_id": None, "avg": {"$avg": "$risk_score"}}}]
    avg_result = list(db.threats.aggregate(avg_pipeline))
    avg_risk = round(avg_result[0]["avg"], 2) if avg_result and avg_result[0]["avg"] else 0.0

    # Threats over time (last 30 days)
    month_ago = datetime.utcnow() - timedelta(days=30)
    timeline_pipeline = [
        {"$match": {"created_at": {"$gte": month_ago}}},
        {
            "$group": {
                "_id": {
                    "$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}
                },
                "count": {"$sum": 1},
            }
        },
        {"$sort": {"_id": 1}},
    ]
    timeline = [
        {"date": doc["_id"], "count": doc["count"]}
        for doc in db.threats.aggregate(timeline_pipeline)
    ]

    # Top sources
    source_pipeline = [
        {"$group": {"_id": "$source", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 10},
    ]
    top_sources = [
        {"source": doc["_id"], "count": doc["count"]}
        for doc in db.threats.aggregate(source_pipeline)
    ]

    # Unread alerts
    unread_alerts = db.alerts.count_documents({"is_read": False})

    return {
        "total_threats": total_threats,
        "by_category": by_category,
        "by_severity": by_severity,
        "recent_count": recent_count,
        "critical_high": critical_high,
        "avg_risk_score": avg_risk,
        "timeline": timeline,
        "top_sources": top_sources,
        "unread_alerts": unread_alerts,
    }


# ─── Source Operations ───────────────────────────────────────────

def insert_source(source_data):
    """Insert a new source."""
    db = get_db()
    doc = {
        "name": source_data.get("name", "Unknown"),
        "url": source_data.get("url", ""),
        "source_type": source_data.get("source_type", "forum"),
        "reliability_score": source_data.get("reliability_score", 0.5),
        "last_scraped": None,
        "is_active": True,
        "pages_scraped": 0,
        "threats_found": 0,
        "created_at": datetime.utcnow(),
    }
    try:
        result = db.sources.insert_one(doc)
        return str(result.inserted_id)
    except Exception:
        return None


def get_sources(active_only=False):
    """Get all sources."""
    db = get_db()
    query = {}
    if active_only:
        query["is_active"] = True
    cursor = db.sources.find(query).sort("created_at", DESCENDING)
    return [_serialize(doc) for doc in cursor]


# ─── Alert Operations ───────────────────────────────────────────

def insert_alert(alert_data):
    """Insert a new alert."""
    db = get_db()
    doc = {
        "threat_id": alert_data.get("threat_id"),
        "alert_type": alert_data.get("alert_type", "system"),
        "message": alert_data.get("message", ""),
        "severity": alert_data.get("severity", "medium"),
        "is_read": False,
        "is_sent": False,
        "created_at": datetime.utcnow(),
    }
    result = db.alerts.insert_one(doc)
    return str(result.inserted_id)


def get_alerts(limit=50, unread_only=False):
    """Get alerts with optional threat title lookup."""
    db = get_db()
    query = {}
    if unread_only:
        query["is_read"] = False

    pipeline = [
        {"$match": query},
        {"$sort": {"created_at": -1}},
        {"$limit": limit},
        {
            "$addFields": {
                "threat_oid": {
                    "$cond": {
                        "if": {"$ne": ["$threat_id", None]},
                        "then": {"$toObjectId": "$threat_id"},
                        "else": None,
                    }
                }
            }
        },
        {
            "$lookup": {
                "from": "threats",
                "localField": "threat_oid",
                "foreignField": "_id",
                "as": "threat_info",
            }
        },
        {
            "$addFields": {
                "threat_title": {
                    "$ifNull": [
                        {"$arrayElemAt": ["$threat_info.title", 0]},
                        "N/A",
                    ]
                }
            }
        },
        {"$project": {"threat_info": 0, "threat_oid": 0}},
    ]
    return [_serialize(doc) for doc in db.alerts.aggregate(pipeline)]


def mark_alert_read(alert_id):
    """Mark an alert as read."""
    db = get_db()
    db.alerts.update_one(
        {"_id": ObjectId(alert_id)}, {"$set": {"is_read": True}}
    )


def mark_all_alerts_read():
    """Mark all alerts as read."""
    db = get_db()
    db.alerts.update_many({}, {"$set": {"is_read": True}})


def clear_all_alerts():
    """Delete all alerts from the database."""
    db = get_db()
    result = db.alerts.delete_many({})
    return result.deleted_count


def delete_alert(alert_id):
    """Delete a single alert by ID."""
    db = get_db()
    db.alerts.delete_one({"_id": ObjectId(alert_id)})


# ─── Scrape Log Operations ──────────────────────────────────────

def insert_scrape_log(log_data):
    """Insert a scrape log entry."""
    db = get_db()
    doc = {
        "source_id": log_data.get("source_id"),
        "status": log_data.get("status", "completed"),
        "pages_scraped": log_data.get("pages_scraped", 0),
        "threats_found": log_data.get("threats_found", 0),
        "errors": log_data.get("errors", ""),
        "duration_seconds": log_data.get("duration_seconds", 0.0),
        "created_at": datetime.utcnow(),
    }
    result = db.scrape_logs.insert_one(doc)
    return str(result.inserted_id)


# ─── Search & Export ────────────────────────────────────────────

def search_threats(query_text, limit=50):
    """Full-text search across threats."""
    db = get_db()
    try:
        cursor = (
            db.threats.find(
                {"$text": {"$search": query_text}},
                {"score": {"$meta": "textScore"}},
            )
            .sort([("score", {"$meta": "textScore"})])
            .limit(limit)
        )
        return [_serialize(doc) for doc in cursor]
    except Exception:
        # Fallback to regex search
        import re
        regex = re.compile(re.escape(query_text), re.IGNORECASE)
        cursor = db.threats.find(
            {"$or": [
                {"title": regex},
                {"description": regex},
                {"raw_content": regex},
                {"source": regex},
            ]}
        ).sort("created_at", DESCENDING).limit(limit)
        return [_serialize(doc) for doc in cursor]


def export_threats_csv():
    """Export all threats as CSV string."""
    import csv, io
    db = get_db()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ID", "Title", "Category", "Severity", "Risk Score",
        "Source", "Source URL", "ML Classification", "ML Confidence",
        "Status", "Keywords", "Created At",
    ])
    for doc in db.threats.find().sort("created_at", DESCENDING):
        writer.writerow([
            str(doc["_id"]),
            doc.get("title", ""),
            doc.get("category", ""),
            doc.get("severity", ""),
            doc.get("risk_score", 0),
            doc.get("source", ""),
            doc.get("source_url", ""),
            doc.get("ml_classification", ""),
            round(doc.get("ml_confidence", 0) * 100, 1),
            doc.get("status", ""),
            "; ".join(doc.get("keywords_matched", [])),
            doc.get("created_at", ""),
        ])
    return output.getvalue()


def export_threats_json():
    """Export all threats as JSON."""
    db = get_db()
    threats = [_serialize(doc) for doc in db.threats.find().sort("created_at", DESCENDING)]
    return json.dumps(threats, indent=2, default=str)


def export_iocs():
    """Export all IOCs (IPs, URLs, hashes) as plain text."""
    db = get_db()
    import re
    ips = set()
    urls = set()

    for doc in db.threats.find({}, {"source_url": 1, "title": 1, "raw_content": 1, "extracted_urls": 1}):
        # Extract IPs from title/content
        for field in ["title", "raw_content"]:
            text = doc.get(field, "")
            found = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', text)
            ips.update(found)
        # Collect URLs
        for u in doc.get("extracted_urls", []):
            if u:
                urls.add(u)
        su = doc.get("source_url", "")
        if su and "http" in su:
            urls.add(su)

    output = "# DarkIntel IOC Export\n"
    output += f"# Generated: {datetime.utcnow().isoformat()}\n\n"
    output += f"# === Malicious IPs ({len(ips)}) ===\n"
    for ip in sorted(ips):
        output += ip + "\n"
    output += f"\n# === Malicious URLs ({len(urls)}) ===\n"
    for url in sorted(urls):
        output += url + "\n"
    return output
