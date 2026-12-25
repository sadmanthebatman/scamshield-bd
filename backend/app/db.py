"""SQLite database for the dashboard.

Group rule: save only the scores and the scam type, never the message, link or
phone number. The table has no column that could hold them.
"""
import os
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

DHAKA = timezone(timedelta(hours=6))
LABELS = ("safe", "suspicious", "dangerous")
COLUMNS = ("created", "kind", "score", "label", "scam_type", "decided_by",
           "ml_score", "rule_score", "link_score", "demo")


def db_path():
    return os.environ.get("SCAMSHIELD_DB", str(Path(__file__).parents[1] / "scamshield.db"))


def connect():
    con = sqlite3.connect(db_path(), timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("""CREATE TABLE IF NOT EXISTS checks (
        id INTEGER PRIMARY KEY, created TEXT NOT NULL, kind TEXT NOT NULL,
        score INTEGER NOT NULL, label TEXT NOT NULL, scam_type TEXT, decided_by TEXT NOT NULL,
        ml_score INTEGER NOT NULL, rule_score INTEGER NOT NULL, link_score INTEGER NOT NULL,
        demo INTEGER NOT NULL DEFAULT 0)""")
    return con


def to_row(result, demo=False, created=None):
    created = (created or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return (created.strftime("%Y-%m-%dT%H:%M:%SZ"), result["kind"], result["score"],
            result["label"], result["scam_type"], result["decided_by"], result["ml"]["score"],
            result["rules"]["score"], result["link"]["score"], int(demo))


def add_rows(rows):
    marks = ",".join("?" * len(COLUMNS))
    with closing(connect()) as con, con:
        con.executemany(f"INSERT INTO checks ({','.join(COLUMNS)}) VALUES ({marks})", rows)


def save(result):
    add_rows([to_row(result)])


def clear_demo():
    with closing(connect()) as con, con:
        return con.execute("DELETE FROM checks WHERE demo = 1").rowcount


def stats(days):
    """Counts for the last `days` days in Bangladesh time. 0 means all time."""
    today = datetime.now(DHAKA).date()
    query, args = "SELECT * FROM checks", ()
    if days:
        start = datetime.combine(today - timedelta(days=days - 1), datetime.min.time(), DHAKA)
        query += " WHERE created >= ?"
        args = (start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),)
    with closing(connect()) as con:
        rows = con.execute(query, args).fetchall()

    per_day = Counter()
    for row in rows:
        day = datetime.fromisoformat(row["created"].replace("Z", "+00:00")).astimezone(DHAKA).date()
        per_day[day, row["label"]] += 1
    first = today - timedelta(days=days - 1) if days else min((d for d, _ in per_day), default=today)
    timeline = []
    for n in range((today - first).days + 1):
        day = first + timedelta(days=n)
        timeline.append({"date": day.isoformat(), **{name: per_day[day, name] for name in LABELS}})

    labels = Counter(r["label"] for r in rows)
    flagged = [r for r in rows if r["score"] >= 30]
    parts = Counter(r["decided_by"] for r in flagged)
    return {
        "days": days, "total": len(rows), "flagged": len(flagged),
        "demo": sum(r["demo"] for r in rows),
        "kinds": {k: sum(r["kind"] == k for r in rows) for k in ("message", "link")},
        "labels": {name: labels[name] for name in LABELS},
        "scam_types": [{"type": t, "count": c} for t, c in
                       Counter(r["scam_type"] for r in flagged).most_common()],
        "decided_by": {name: parts[name] for name in ("ml", "rules", "link")},
        "timeline": timeline,
        "temporary": bool(os.environ.get("VERCEL")),
    }
