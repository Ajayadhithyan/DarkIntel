# DarkIntel — Dark Web Threat Intelligence Platform

Real-time threat intelligence platform that collects, processes, analyzes, and alerts on cyber threats from multiple intelligence feeds.

## Features

- **7 Live Threat Feeds** — URLhaus, FeodoTracker, OpenPhish, blocklist.de, ThreatFox, MalwareBazaar, CINSscore
- **ML-Powered Classification** — Naive Bayes classifier for automatic threat categorization
- **MITRE ATT&CK Mapping** — Maps threats to industry-standard ATT&CK techniques
- **GeoIP Enrichment** — Auto-enriches IP threats with geographic data (country, ISP, ASN)
- **Real-Time Alerts** — Telegram bot notifications for high-risk threats
- **Threat Response** — Investigate IPs, block in Windows Firewall, check active connections
- **Export Reports** — Download threat data as CSV, JSON, or IOC lists
- **Full-Text Search** — Search across all threats instantly
- **Tor Integration** — Route .onion scraping through Tor SOCKS5 proxy
- **Automated Scheduler** — Background thread auto-fetches feeds every 30 minutes
- **Threat Deduplication** — Prevents duplicate entries across scan cycles
- **Interactive Dashboard** — Real-time charts, risk scores, and threat timeline

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Flask Web Server                      │
├──────────┬──────────┬──────────┬──────────┬─────────────┤
│Collector │Processor │Analyzer  │Enrichment│  Response   │
│(7 feeds) │(NLP/IOC) │(ML+Rules)│(GeoIP/VT)│(Firewall)  │
├──────────┴──────────┴──────────┴──────────┴─────────────┤
│              MongoDB    │    Telegram Alerts              │
└─────────────────────────┴────────────────────────────────┘
```

## Quick Start

### Prerequisites
- Python 3.10+
- MongoDB (running on localhost:27017)
- Tor (optional, for .onion scraping)

### Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/DarkIntel.git
cd DarkIntel

# Install dependencies
pip install -r requirements.txt

# Download NLTK data
python -c "import nltk; nltk.download('punkt'); nltk.download('stopwords')"
```

### Configuration

Create a `.env` file in the project root:

```env
TELEGRAM_BOT_TOKEN=your_bot_token_here
TELEGRAM_CHAT_ID=your_chat_id_here
```

### Run

```bash
python app.py
```

Open http://127.0.0.1:5000 in your browser.

## Project Structure

```
DarkIntel/
├── app.py                  # Flask application & API routes
├── config.py               # Configuration & environment variables
├── requirements.txt        # Python dependencies
├── .env                    # Local secrets (not in git)
├── modules/
│   ├── collector.py        # Data collection (7 threat feeds + Tor)
│   ├── processor.py        # NLP processing & IOC extraction
│   ├── analyzer.py         # ML classification + rule-based analysis
│   ├── risk_scorer.py      # 5-factor risk scoring engine
│   ├── storage.py          # MongoDB operations & exports
│   ├── alerts.py           # Telegram & email notifications
│   ├── scheduler.py        # Background task scheduler
│   ├── enrichment.py       # GeoIP & VirusTotal lookups
│   ├── mitre.py            # MITRE ATT&CK technique mapping
│   └── response.py         # Threat response (firewall blocking)
├── ml/
│   └── classifier.py       # ML model training
├── templates/              # Jinja2 HTML templates
│   ├── base.html           # Layout with search & export
│   ├── dashboard.html      # Main dashboard with charts
│   ├── threats.html        # Threat listing
│   ├── threat_detail.html  # Threat detail with MITRE & GeoIP
│   ├── alerts.html         # Alert center
│   ├── sources.html        # Feed sources
│   └── settings.html       # Platform settings
└── static/
    └── css/style.css       # Dashboard styling
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/scan/feeds` | POST | Trigger manual feed scan |
| `/api/threats` | GET | List threats (with filters) |
| `/api/threat/<id>` | GET | Get threat details |
| `/api/search?q=` | GET | Full-text search |
| `/api/export/csv` | GET | Export threats as CSV |
| `/api/export/json` | GET | Export threats as JSON |
| `/api/export/iocs` | GET | Export IOC list |
| `/api/mitre/attack` | GET | MITRE ATT&CK heatmap |
| `/api/enrich/<ip>` | GET | GeoIP enrichment |
| `/api/response/investigate/<ip>` | GET | Investigate IP |
| `/api/response/block/<ip>` | POST | Block IP in firewall |
| `/api/tor/status` | GET | Tor connection status |

## Threat Intelligence Feeds

| Feed | Provider | Data Type |
|------|----------|-----------|
| URLhaus | abuse.ch | Malware distribution URLs |
| FeodoTracker | abuse.ch | C2 server IPs (banking trojans) |
| ThreatFox | abuse.ch | Malware IOCs |
| MalwareBazaar | abuse.ch | Malware samples & hashes |
| OpenPhish | OpenPhish | Phishing URLs |
| blocklist.de | blocklist.de | Attacker IPs |
| CINSscore | CINSscore | Malicious host IPs |

## Security Notice

This platform is designed for **cybersecurity research and educational purposes**. Always ensure compliance with applicable laws and regulations when using threat intelligence tools.

## License

MIT License
