"""Measures every part and the final result on the test messages (Member 6).

    python evaluate.py
A message counts as caught when its score is 30 or more. Each source is
reported on its own, because everyday SMS are all safe and Telegram is mostly scams.
"""
import csv
import json
from pathlib import Path

from app import combine
from app.team import RULES_DIR

SOURCES = {"bangalabarta": "BangalaBarta", "financial_scams": "Financial scams",
           "everyday_sms": "Everyday SMS", "telegram": "Telegram posts", "own": "Our own messages"}
METHODS = {"ml": lambda r: r["ml"]["score"], "rules": lambda r: r["rules"]["score"],
           "link": lambda r: r["link"]["score"],
           "ml_rules": lambda r: max(r["ml"]["score"], r["rules"]["score"]),
           "combined": lambda r: r["score"]}


def read(name):
    with open(RULES_DIR / name, encoding="utf-8-sig", newline="") as file:
        return [(row.get("source", "own"), row["text"], row["is_scam"] == "1")
                for row in csv.DictReader(file)]


def measure(rows, score):
    tp = sum(score(r) >= combine.FLAGGED for r, scam in rows if scam)
    fp = sum(score(r) >= combine.FLAGGED for r, scam in rows if not scam)
    scams = sum(scam for _, scam in rows)
    safe = len(rows) - scams
    pct = lambda a, b: round(100 * a / b, 1) if b else None  # noqa: E731
    return {"missed": scams - tp, "correct_safe": safe - fp,
            "caught": tp, "false_alarms": fp, "recall": pct(tp, scams),
            "precision": pct(tp, tp + fp) if scams else None, "false_alarm_rate": pct(fp, safe)}


def main():
    assert combine.model, "Run train_model.py first"
    checked = [(source, combine.check(text), scam)
               for name in ("test.csv", "telegram_test.csv", "own_test_messages.csv")
               for source, text, scam in read(name)]
    out = []
    for key, name in SOURCES.items():
        rows = [(r, scam) for source, r, scam in checked if source == key]
        out.append({"key": key, "name": name, "scams": sum(s for _, s in rows),
                    "safe": sum(not s for _, s in rows),
                    "methods": {m: measure(rows, f) for m, f in METHODS.items()}})
        print(f"\n{name}: {out[-1]['scams']} scams, {out[-1]['safe']} safe")
        for m, v in out[-1]["methods"].items():
            print(f"  {m:9} caught {v['caught']:5}  false alarms {v['false_alarms']:4}  "
                  f"precision {v['precision']}  recall {v['recall']}")
    Path(__file__).parent.joinpath("app", "results.json").write_text(
        json.dumps({"sources": out}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
