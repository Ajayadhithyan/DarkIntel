"""
Threat Feeds Module - Integration with external threat intelligence feeds.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import requests
except ImportError:
    requests = None

# Public threat feed URLs (free/open sources)
FEEDS = {
    'abuse_ch_malware': 'https://urlhaus-api.abuse.ch/v1/urls/recent/',
    'phishtank': 'http://data.phishtank.com/data/online-valid.json',
    'blocklist_de': 'https://lists.blocklist.de/lists/all.txt',
}

class ThreatFeedManager:
    def __init__(self):
        self.feeds = FEEDS

    def fetch_feed(self, feed_name):
        """Fetch data from a specific threat feed."""
        if not requests:
            return {'success': False, 'error': 'requests not installed'}
        url = self.feeds.get(feed_name)
        if not url:
            return {'success': False, 'error': f'Unknown feed: {feed_name}'}
        try:
            r = requests.get(url, timeout=30)
            r.raise_for_status()
            try:
                data = r.json()
            except Exception:
                data = r.text
            return {'success': True, 'feed': feed_name, 'data': data}
        except Exception as e:
            return {'success': False, 'feed': feed_name, 'error': str(e)}

    def get_available_feeds(self):
        return list(self.feeds.keys())
