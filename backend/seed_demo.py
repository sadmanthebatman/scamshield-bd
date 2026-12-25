"""Fills the dashboard with demo checks, or removes them.

    python seed_demo.py            add the team's 170 own and practice messages
    python seed_demo.py --clear    remove every demo row
    python seed_demo.py --export   save the scores in app/demo_rows.json for Vercel
The scores are real, the dates are invented, and every row is marked as demo.
"""
import csv
import json
import sys
from pathlib import Path

from app import combine, db
from app.demo import spread
from app.team import RULES_DIR


def results():
    for name in ("own_test_messages.csv", "practice_messages.csv"):
        with open(RULES_DIR / name, encoding="utf-8-sig", newline="") as file:
            for row in csv.DictReader(file):
                r = combine.check(row["text"])
                yield {**{k: r[k] for k in ("kind", "score", "label", "scam_type", "decided_by")},
                       **{k: {"score": r[k]["score"]} for k in ("ml", "rules", "link")}}


if "--export" in sys.argv:
    path = Path(__file__).parent / "app" / "demo_rows.json"
    path.write_text(json.dumps(list(results())), encoding="utf-8")
    print("Saved", path.name)
else:
    print("Removed", db.clear_demo(), "old demo rows")
    if "--clear" not in sys.argv:
        rows = [db.to_row(r, demo=True, created=when) for r, when in spread(list(results()))]
        db.add_rows(rows)
        print("Added", len(rows), "demo rows")
