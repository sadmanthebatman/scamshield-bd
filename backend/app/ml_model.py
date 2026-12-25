"""Runs Tohsin's TF-IDF + Logistic Regression model without scikit-learn.

train_model.py trains with scikit-learn and saves the learned numbers in
scam_model.json. This file does the same maths, so the website stays small
and does not depend on a scikit-learn version. A test compares the two.
"""
import json
import math
import re
from collections import Counter
from pathlib import Path

from .team import clean_text

MODEL_FILE = Path(__file__).with_name("scam_model.json")


class ScamModel:
    def __init__(self, path=MODEL_FILE):
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        self.token = re.compile(data["token_pattern"])
        self.intercept = data["intercept"]
        self.words = data["words"]                  # word -> [idf, weight]

    def predict(self, text):
        """Return the scam score of a message, from 0 to 1."""
        counts = Counter(w for w in self.token.findall(clean_text(text)) if w in self.words)
        values = {w: n * self.words[w][0] for w, n in counts.items()}
        length = math.sqrt(sum(v * v for v in values.values())) or 1.0
        total = self.intercept + sum(v / length * self.words[w][1] for w, v in values.items())
        return 1 / (1 + math.exp(-total))


def load_model(path=MODEL_FILE):
    """Return the model, or None when it has not been trained yet."""
    return ScamModel(path) if Path(path).exists() else None
