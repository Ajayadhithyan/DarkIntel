"""
ML Classifier - Train and use a threat classification model.
"""
import os, sys, pickle
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import ML_MODEL_PATH, THREAT_KEYWORDS

def generate_training_data():
    """Generate synthetic training data from keyword lists."""
    import random
    texts, labels = [], []
    for cat, kws in THREAT_KEYWORDS.items():
        for _ in range(200):
            sample_kws = random.sample(kws, min(random.randint(2, 5), len(kws)))
            filler = random.choice(['found on forum', 'posted today', 'new listing',
                                    'available now', 'verified seller', 'dark web'])
            texts.append(' '.join(sample_kws) + ' ' + filler)
            labels.append(cat)
    return texts, labels

def train_model():
    """Train a text classification model and save it."""
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.model_selection import cross_val_score

    texts, labels = generate_training_data()
    vectorizer = TfidfVectorizer(max_features=5000, ngram_range=(1, 2))
    X = vectorizer.fit_transform(texts)

    model = MultinomialNB(alpha=0.1)
    model.fit(X, labels)

    scores = cross_val_score(model, X, labels, cv=5, scoring='accuracy')
    print(f"[+] Model trained. CV Accuracy: {scores.mean():.2%} (+/- {scores.std():.2%})")

    os.makedirs(os.path.dirname(ML_MODEL_PATH), exist_ok=True)
    with open(ML_MODEL_PATH, 'wb') as f:
        pickle.dump({'model': model, 'vectorizer': vectorizer}, f)
    print(f"[+] Model saved to {ML_MODEL_PATH}")
    return model, vectorizer

if __name__ == '__main__':
    train_model()
