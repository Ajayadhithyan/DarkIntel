"""
Processing Module - Extracts structured data from raw scraped content.
"""

import re
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import THREAT_KEYWORDS


class DataProcessor:
    """Processes raw scraped data to extract structured threat intelligence."""

    def __init__(self):
        self.threat_keywords = THREAT_KEYWORDS
        self.email_re = re.compile(r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}')
        self.cred_re = re.compile(r'([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})\s*[:|\|]\s*(\S+)')
        self.url_re = re.compile(r'https?://[^\s<>"{}|\\^`\[\]]+|[a-zA-Z0-9\-]+\.onion[^\s]*')
        self.ip_re = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        self.btc_re = re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|bc1[a-zA-HJ-NP-Z0-9]{39,59}\b')
        self.hash_re = re.compile(r'\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b')

    def process(self, raw_content, source_name="unknown"):
        """Process raw content and return structured data."""
        if not raw_content:
            return self._empty_result()

        text = re.sub(r'<[^>]+>', ' ', raw_content)
        text = re.sub(r'\s+', ' ', text).strip()

        emails = list(set(self.email_re.findall(text)))[:100]
        credentials = self._extract_credentials(text)
        urls = list(set(self.url_re.findall(text)))[:50]
        ips = [ip for ip in set(self.ip_re.findall(text))
               if all(0 <= int(p) <= 255 for p in ip.split('.'))][:50]
        btc = list(set(self.btc_re.findall(text)))[:20]

        hashes = []
        for h in set(self.hash_re.findall(text)):
            htype = {32: 'MD5', 40: 'SHA1', 64: 'SHA256'}.get(len(h))
            if htype:
                hashes.append({'hash': h, 'type': htype})

        matched_kw, categories = self._match_keywords(text)
        category = self._pick_category(categories, credentials, emails)
        severity = self._calc_severity(category, len(credentials), len(emails), len(matched_kw), len(btc))

        return {
            'extracted_emails': emails,
            'extracted_credentials': credentials,
            'extracted_urls': urls,
            'extracted_ips': ips,
            'extracted_btc_addresses': btc,
            'extracted_hashes': hashes[:50],
            'keywords_matched': matched_kw,
            'categories_detected': categories,
            'primary_category': category,
            'severity': severity,
            'source': source_name,
            'stats': {
                'email_count': len(emails),
                'credential_count': len(credentials),
                'url_count': len(urls),
                'ip_count': len(ips),
                'keyword_count': len(matched_kw),
            },
        }

    def _extract_credentials(self, text):
        seen, result = set(), []
        for email, pwd in self.cred_re.findall(text):
            if email not in seen:
                seen.add(email)
                masked = pwd[:2] + '*' * max(len(pwd) - 2, 0) if len(pwd) > 2 else '***'
                result.append({'email': email, 'password_masked': masked})
        return result[:100]

    def _match_keywords(self, text):
        lower = text.lower()
        matched, categories = [], {}
        for cat, kws in self.threat_keywords.items():
            hits = [kw for kw in kws if kw.lower() in lower]
            if hits:
                categories[cat] = len(hits)
                matched.extend(hits)
        return list(set(matched)), categories

    def _pick_category(self, categories, creds, emails):
        if categories:
            return max(categories, key=categories.get)
        if creds:
            return 'stolen_credentials'
        if emails:
            return 'data_leak'
        return 'other'

    def _calc_severity(self, cat, cred_n, email_n, kw_n, btc_n):
        s = {'ransomware': 4, 'stolen_credentials': 3, 'data_leak': 3,
             'malware': 3, 'exploit': 3, 'carding': 2,
             'fraud': 2, 'phishing': 2, 'other': 1}.get(cat, 1)
        if cred_n > 50: s += 3
        elif cred_n > 10: s += 2
        elif cred_n > 0: s += 1
        if email_n > 100: s += 2
        elif email_n > 20: s += 1
        if kw_n > 5: s += 2
        elif kw_n > 2: s += 1
        if btc_n > 0: s += 1
        if s >= 8: return 'critical'
        if s >= 6: return 'high'
        if s >= 4: return 'medium'
        if s >= 2: return 'low'
        return 'info'

    def _empty_result(self):
        return {
            'extracted_emails': [], 'extracted_credentials': [],
            'extracted_urls': [], 'extracted_ips': [],
            'extracted_btc_addresses': [], 'extracted_hashes': [],
            'keywords_matched': [], 'categories_detected': {},
            'primary_category': 'other', 'severity': 'info',
            'source': 'unknown',
            'stats': {'email_count': 0, 'credential_count': 0,
                      'url_count': 0, 'ip_count': 0, 'keyword_count': 0},
        }
