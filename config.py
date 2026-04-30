"""
Dark Web Threat Intelligence Platform - Configuration
"""
import os

# Load .env file if it exists (keeps secrets out of code)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Base directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
ML_MODEL_PATH = os.path.join(BASE_DIR, "ml", "threat_model.pkl")

# MongoDB Configuration
MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017/")
MONGO_DB_NAME = os.environ.get("MONGO_DB_NAME", "darkweb_threat_intel")

# Flask Configuration
FLASK_HOST = "127.0.0.1"
FLASK_PORT = 5000
FLASK_DEBUG = True
SECRET_KEY = os.environ.get("SECRET_KEY", "darkweb-threat-intel-secret-key-change-in-production")

# Tor Configuration
TOR_SOCKS_HOST = "127.0.0.1"
TOR_SOCKS_PORT = 9050
TOR_CONTROL_PORT = 9051

# Scraping Configuration
REQUEST_TIMEOUT = 30
MAX_RETRIES = 3
CRAWL_DELAY = 5  # seconds between requests
MAX_PAGES_PER_SOURCE = 50
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; rv:109.0) Gecko/20100101 Firefox/115.0"

# Demo Mode (set to True to use simulated data instead of live scraping)
DEMO_MODE = False

# Scheduler Configuration
SCHEDULER_INTERVAL_MINUTES = 30  # Auto-fetch feeds every N minutes
SCHEDULER_AUTO_START = True       # Start scheduler on app launch

# Threat Categories
THREAT_CATEGORIES = [
    "data_leak",
    "stolen_credentials",
    "malware",
    "fraud",
    "ransomware",
    "phishing",
    "exploit",
    "carding",
    "other"
]

# Severity Levels
SEVERITY_LEVELS = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1
}

# Threat Detection Keywords
THREAT_KEYWORDS = {
    "data_leak": [
        "database dump", "data leak", "leaked data", "data breach",
        "dump", "exposed database", "leaked records", "data exposed",
        "sql dump", "mongodb leak", "elasticsearch exposed"
    ],
    "stolen_credentials": [
        "password dump", "credential leak", "login credentials",
        "email:pass", "combo list", "account dump", "stolen accounts",
        "cracked accounts", "username password", "credentials for sale"
    ],
    "malware": [
        "malware", "trojan", "rat", "keylogger", "backdoor",
        "ransomware builder", "crypter", "botnet", "rootkit",
        "exploit kit", "payload", "c2 server", "command and control"
    ],
    "fraud": [
        "fraud", "scam", "fake id", "counterfeit", "money laundering",
        "wire transfer", "bank drop", "fullz", "social engineering",
        "identity theft", "fake documents"
    ],
    "ransomware": [
        "ransomware", "ransom", "encrypted files", "decrypt",
        "bitcoin payment", "data hostage", "lockbit", "conti",
        "revil", "blackcat", "alphv"
    ],
    "phishing": [
        "phishing kit", "phishing page", "login page clone",
        "credential harvester", "spear phishing", "email template",
        "social engineering kit"
    ],
    "exploit": [
        "zero day", "0day", "exploit", "vulnerability", "cve-",
        "remote code execution", "rce", "privilege escalation",
        "buffer overflow", "sql injection"
    ],
    "carding": [
        "credit card", "cc dump", "cvv", "fullz", "card dump",
        "bin list", "carding", "skimmer", "atm malware",
        "payment card", "track1", "track2"
    ]
}

# Alert Configuration
ALERT_EMAIL_ENABLED = False
SMTP_SERVER = "smtp.gmail.com"
SMTP_PORT = 587
SMTP_USERNAME = os.environ.get("SMTP_USERNAME", "")
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
ALERT_RECIPIENTS = []

ALERT_TELEGRAM_ENABLED = True
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")

# Risk Scoring Weights
RISK_WEIGHTS = {
    "severity": 0.30,
    "recency": 0.20,
    "source_reliability": 0.15,
    "category_weight": 0.20,
    "volume": 0.15
}

CATEGORY_RISK_WEIGHTS = {
    "ransomware": 1.0,
    "stolen_credentials": 0.9,
    "data_leak": 0.85,
    "malware": 0.8,
    "exploit": 0.75,
    "carding": 0.7,
    "fraud": 0.6,
    "phishing": 0.5,
    "other": 0.3
}
