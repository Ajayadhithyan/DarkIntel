"""
Analyzer Module - Threat analysis using rules and ML.
"""
import os, sys, pickle
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import ML_MODEL_PATH

class ThreatAnalyzer:
    def __init__(self):
        self.ml_model = None
        self.vectorizer = None
        self._load_model()

    def _load_model(self):
        try:
            if os.path.exists(ML_MODEL_PATH):
                with open(ML_MODEL_PATH, 'rb') as f:
                    b = pickle.load(f)
                self.ml_model = b.get('model')
                self.vectorizer = b.get('vectorizer')
        except Exception:
            pass

    def analyze(self, processed_data):
        rule = self._rule_based(processed_data)
        ml = self._ml_based(processed_data)
        if ml and ml['confidence'] > 0.7:
            cat, conf = ml['category'], ml['confidence']
        else:
            cat, conf = rule['category'], rule['confidence']
        return {
            'category': cat, 'severity': processed_data.get('severity', 'medium'),
            'ml_classification': ml['category'] if ml else None,
            'ml_confidence': ml['confidence'] if ml else 0.0,
            'rule_classification': rule['category'],
            'rule_confidence': rule['confidence'],
            'indicators': rule.get('indicators', []),
        }

    def _rule_based(self, data):
        cats = data.get('categories_detected', {})
        indicators = []
        cc = data.get('stats', {}).get('credential_count', 0)
        ec = data.get('stats', {}).get('email_count', 0)
        kc = data.get('stats', {}).get('keyword_count', 0)
        if cc: indicators.append(f'{cc} credential pairs')
        if ec: indicators.append(f'{ec} emails found')
        if kc: indicators.append(f'{kc} keywords matched')
        if cats:
            best = max(cats, key=cats.get)
            conf = min(0.5 + cats[best] * 0.1, 0.95)
        else:
            best = data.get('primary_category', 'other')
            conf = 0.3
        return {'category': best, 'confidence': round(conf, 2), 'indicators': indicators}

    def _ml_based(self, data):
        if not self.ml_model or not self.vectorizer:
            return None
        try:
            text = ' '.join(data.get('keywords_matched', [])) + ' ' + data.get('primary_category', '')
            if not text.strip(): return None
            vec = self.vectorizer.transform([text])
            return {'category': self.ml_model.predict(vec)[0],
                    'confidence': round(float(max(self.ml_model.predict_proba(vec)[0])), 2)}
        except Exception:
            return None
