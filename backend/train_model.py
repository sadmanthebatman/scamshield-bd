"""Trains the website's model with the same settings as Tohsin's notebook.

    python train_model.py
Learns from train.csv only. Saves models/scam_model.joblib (scikit-learn) and
app/scam_model.json (the same numbers, which the website reads).
"""
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from app.team import RULES_DIR

HERE = Path(__file__).parent
PATTERN = r"[a-z0-9\u0980-\u09ff]+"

train = pd.read_csv(RULES_DIR / "train.csv", keep_default_na=False)
model = make_pipeline(TfidfVectorizer(token_pattern=PATTERN), LogisticRegression(C=10, max_iter=1000))
model.fit(train["text"], train["is_scam"])

(HERE / "models").mkdir(exist_ok=True)
joblib.dump(model, HERE / "models" / "scam_model.joblib")
tfidf, lr = model[0], model[1]
words = {w: [float(tfidf.idf_[i]), float(lr.coef_[0][i])] for w, i in tfidf.vocabulary_.items()}
(HERE / "app" / "scam_model.json").write_text(json.dumps(
    {"token_pattern": PATTERN, "intercept": float(lr.intercept_[0]), "words": words},
    ensure_ascii=False), encoding="utf-8")
print(f"Trained on {len(train)} messages, {len(words)} words")
