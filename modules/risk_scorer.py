"""
Risk Scorer - Calculates composite risk scores for threats.
"""
import os, sys
from datetime import datetime, timedelta
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import RISK_WEIGHTS, CATEGORY_RISK_WEIGHTS, SEVERITY_LEVELS

class RiskScorer:
    def __init__(self):
        self.weights = RISK_WEIGHTS
        self.cat_weights = CATEGORY_RISK_WEIGHTS
        self.sev_levels = SEVERITY_LEVELS

    def score(self, threat_data):
        sev = self._severity_score(threat_data.get('severity', 'medium'))
        rec = self._recency_score(threat_data.get('created_at'))
        src = threat_data.get('source_reliability', 0.5)
        cat = self.cat_weights.get(threat_data.get('category', 'other'), 0.3)
        vol = self._volume_score(threat_data)
        raw = (sev * self.weights['severity'] +
               rec * self.weights['recency'] +
               src * self.weights['source_reliability'] +
               cat * self.weights['category_weight'] +
               vol * self.weights['volume'])
        final = round(min(max(raw * 100, 0), 100), 1)
        return {'risk_score': final, 'risk_level': self._level(final),
                'components': {'severity': round(sev, 2), 'recency': round(rec, 2),
                               'source': round(src, 2), 'category': round(cat, 2), 'volume': round(vol, 2)}}

    def _severity_score(self, sev):
        return self.sev_levels.get(sev, 1) / 5.0

    def _recency_score(self, created_at):
        if not created_at:
            return 0.5
        try:
            if isinstance(created_at, str):
                created_at = datetime.fromisoformat(created_at.replace('Z', '+00:00'))
            age = (datetime.utcnow() - created_at.replace(tzinfo=None)).total_seconds() / 3600
            if age < 24: return 1.0
            if age < 72: return 0.8
            if age < 168: return 0.6
            if age < 720: return 0.4
            return 0.2
        except Exception:
            return 0.5

    def _volume_score(self, data):
        s = data.get('stats', {})
        total = s.get('email_count', 0) + s.get('credential_count', 0) * 2 + s.get('keyword_count', 0)
        if total > 100: return 1.0
        if total > 50: return 0.8
        if total > 20: return 0.6
        if total > 5: return 0.4
        return 0.2

    def _level(self, score):
        if score >= 80: return 'critical'
        if score >= 60: return 'high'
        if score >= 40: return 'medium'
        if score >= 20: return 'low'
        return 'info'
