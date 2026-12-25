"""Demo rows for the dashboard: scores only, spread over the last 30 days."""
import json
import random
from datetime import datetime, timedelta, timezone


def spread(results):
    """Give each result an invented time. The scores themselves are real."""
    rng, now = random.Random(496), datetime.now(timezone.utc)
    return [(r, now - timedelta(days=29 * rng.random() ** 1.4)) for r in results]


def rows_from_file(path):
    from .db import to_row
    results = json.loads(path.read_text(encoding="utf-8"))
    return [to_row(r, demo=True, created=when) for r, when in spread(results)]
