"""
Threat Enrichment Module - WHOIS, GeoIP, VirusTotal lookups.
Auto-enriches threats with geographic and reputation data.
"""
import logging
import json
import re
import requests

log = logging.getLogger("enrichment")


class ThreatEnricher:
    """Enriches threat IOCs with external intelligence."""

    def __init__(self, vt_api_key=None):
        self.vt_api_key = vt_api_key
        # GeoIP using free ip-api.com (no key needed, 45 req/min)
        self.geoip_url = "http://ip-api.com/json/{ip}?fields=status,country,countryCode,region,city,lat,lon,isp,org,as"

    def enrich_ip(self, ip):
        """Full enrichment for an IP address."""
        result = {"ip": ip}
        result["geo"] = self._geoip_lookup(ip)
        if self.vt_api_key:
            result["virustotal"] = self._vt_ip_lookup(ip)
        return result

    def _geoip_lookup(self, ip):
        """Free GeoIP lookup via ip-api.com."""
        try:
            r = requests.get(
                self.geoip_url.format(ip=ip), timeout=5
            )
            data = r.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "country_code": data.get("countryCode", ""),
                    "region": data.get("region", ""),
                    "city": data.get("city", ""),
                    "lat": data.get("lat", 0),
                    "lon": data.get("lon", 0),
                    "isp": data.get("isp", ""),
                    "org": data.get("org", ""),
                    "asn": data.get("as", ""),
                }
            return {"country": "Unknown", "error": "Lookup failed"}
        except Exception as e:
            return {"country": "Unknown", "error": str(e)}

    def _vt_ip_lookup(self, ip):
        """VirusTotal IP lookup (requires free API key)."""
        if not self.vt_api_key:
            return {"error": "No API key configured"}
        try:
            r = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": self.vt_api_key},
                timeout=10,
            )
            if r.status_code == 200:
                data = r.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "reputation": data.get("reputation", 0),
                    "country": data.get("country", ""),
                    "as_owner": data.get("as_owner", ""),
                }
            return {"error": f"API returned {r.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    def enrich_url(self, url):
        """Enrich a URL with VT data."""
        if not self.vt_api_key:
            return {"error": "No API key"}
        try:
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            r = requests.get(
                f"https://www.virustotal.com/api/v3/urls/{url_id}",
                headers={"x-apikey": self.vt_api_key},
                timeout=10,
            )
            if r.status_code == 200:
                data = r.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                return {
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                }
            return {"error": f"API returned {r.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    def batch_enrich_ips(self, ip_list, max_ips=10):
        """Enrich multiple IPs (rate-limited)."""
        import time
        results = {}
        for ip in ip_list[:max_ips]:
            results[ip] = self.enrich_ip(ip)
            time.sleep(0.5)  # Rate limit
        return results
