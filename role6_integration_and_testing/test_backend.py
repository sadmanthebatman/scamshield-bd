import csv
import sqlite3
from pathlib import Path

import joblib
import pytest
from fastapi.testclient import TestClient

from app import combine, db
from app.main import app
from app.team import RULES_DIR, clean_text

client = TestClient(app)


class FakeModel:
    def __init__(self, p):
        self.p = p

    def predict(self, text):
        return self.p


@pytest.fixture(autouse=True)
def own_database(tmp_path, monkeypatch):
    monkeypatch.setenv("SCAMSHIELD_DB", str(tmp_path / "test.db"))


def test_json_model_equals_scikit_learn():
    path = Path(__file__).parents[1] / "models" / "scam_model.joblib"
    if not path.exists():
        pytest.skip("run train_model.py first")
    with open(RULES_DIR / "test.csv", encoding="utf-8-sig", newline="") as f:
        texts = [r["text"] for r in csv.DictReader(f)] + ["", "???", "zzzz unknownword"]
    expected = joblib.load(path).predict_proba([clean_text(t) for t in texts])[:, 1]
    for text, p in zip(texts, expected):
        assert combine.model.predict(text) == pytest.approx(p, abs=1e-9)


def test_ml_below_50_counts_as_zero():
    r = combine.check("hello there", FakeModel(0.499))
    assert (r["ml"]["raw_score"], r["ml"]["score"], r["label"]) == (50, 0, "safe")
    assert combine.check("hello there", FakeModel(0.5))["score"] == 50


def test_highest_score_wins():
    text = "Apni lottery te 5 lakh taka jitechen"               # rules give 40
    assert combine.check(text, FakeModel(0.1))["decided_by"] == "rules"
    r = combine.check(text, FakeModel(0.9))
    assert (r["score"], r["decided_by"], r["scam_type"]) == (90, "ml", "Fake prize")
    r = combine.check("dekho http://n4gad-bonus.shop", FakeModel(0.1))
    assert (r["decided_by"], r["scam_type"], r["label"]) == ("link", "Risky link", "dangerous")


def test_ml_only_is_other_with_the_agreed_reason():
    r = combine.check("hello there", FakeModel(0.9))
    assert r["scam_type"] == "Other" and r["ml"]["reasons"] == [combine.ML_REASON]


def test_safe_message_has_no_scam_type():
    assert combine.check("visit www.example.com today", FakeModel(0.1))["scam_type"] is None


@pytest.mark.parametrize("text", ["bkash-verify.xyz", " https://nagad-bonus.shop \n",
                                  "103.21.44.7/bkash/login", "hxxp://bkash-gift[.]club"])
def test_only_a_link_uses_only_the_link_checker(text):
    r = combine.check(text, FakeModel(0.99))
    assert r["kind"] == "link" and r["decided_by"] == "link" and r["score"] >= 30
    assert not r["ml"]["used"] and not r["rules"]["used"] and r["report"]["links"]


def test_official_link_is_safe():
    r = combine.check("https://www.bkash.com", FakeModel(0.99))
    assert (r["score"], r["label"], r["link"]["label"]) == (0, "safe", "safe")


@pytest.mark.parametrize("text", ["hello", "a@b.com", "B.Sc", "3.5", "01712345678"])
def test_not_a_link(text):
    assert combine.check(text, FakeModel(0.1))["kind"] == "message"


def test_works_without_the_model():
    r = combine.check("আপনার একাউন্ট চালু রাখতে পিন নম্বরটি দিন", None)
    assert r["label"] == "dangerous" and not r["ml"]["available"]


@pytest.mark.parametrize("body", [{"text": ""}, {"text": "  \n"}, {"text": "a" * 5001}, {}])
def test_bad_input(body):
    assert client.post("/api/check", json=body).status_code == 422
    assert client.get("/api/stats").json()["total"] == 0


def test_message_never_reaches_the_database():
    text = "SECRETWORD send your PIN to 01712345678 http://bkash-verify.xyz"
    assert client.post("/api/check", json={"text": text}).json()["label"] == "dangerous"
    raw = Path(db.db_path()).read_bytes()
    for part in (b"SECRETWORD", b"secretword", b"01712345678", b"bkash"):
        assert part not in raw
    columns = {r[1] for r in sqlite3.connect(db.db_path()).execute("PRAGMA table_info(checks)")}
    assert columns == {"id", *db.COLUMNS}


def test_stats_add_up():
    for text in ("https://www.bkash.com", "bkash-verify.xyz", "Send your PIN now"):
        client.post("/api/check", json={"text": text})
    for days, length in ((7, 7), (30, 30), (0, 1)):
        s = client.get(f"/api/stats?days={days}").json()
        assert s["total"] == 3 and s["flagged"] == 2 and len(s["timeline"]) == length
        assert sum(s["labels"].values()) == 3 == sum(
            d["safe"] + d["suspicious"] + d["dangerous"] for d in s["timeline"])
        assert sum(t["count"] for t in s["scam_types"]) == 2 == sum(s["decided_by"].values())
    assert client.get("/api/stats?days=5").status_code == 422


def test_demo_rows_can_be_removed():
    db.save(combine.check("hi", None))
    db.add_rows([db.to_row(combine.check("hi", None), demo=True)])
    assert db.stats(7)["demo"] == 1 and db.clear_demo() == 1 and db.stats(7)["total"] == 1

@pytest.mark.parametrize("score,label", [(0,"safe"), (29,"safe"), (30,"suspicious"),
                                         (59,"suspicious"), (60,"dangerous"), (100,"dangerous")])
def test_boundary_through_dashboard(score, label, monkeypatch):
    monkeypatch.setattr(combine, "model", None)
    monkeypatch.setattr(combine, "check_message", lambda _: {
        "score": score, "scam_type": None, "reasons": ["example"] if score else []})
    result = client.post("/api/check", json={"text": "example"}).json()
    assert (result["score"], result["label"]) == (score, label)
    stats = client.get("/api/stats").json()
    assert stats["labels"][label] == 1
    assert stats["flagged"] == int(score >= 30)


def test_mixed_input_and_fallback(monkeypatch):
    text = "Send your PIN now http://bkash-verify.xyz"
    for model in (combine.model, None):
        monkeypatch.setattr(combine, "model", model)
        r = client.post("/api/check", json={"text": text}).json()
        assert r["ml"]["used"] == (model is not None)
        assert r["rules"]["used"] and r["link"]["used"]
        assert r["label"] == "dangerous"
        assert r["reasons"] and set(r["reasons"]) == {
            reason for part in ("ml", "rules", "link") for reason in r[part]["reasons"]}


def test_metric_denominators():
    from evaluate import measure
    rows = [(30, True), (29, True), (60, False), (0, False), (20, False)]
    assert measure(rows, lambda x: x) == {
        "caught": 1, "missed": 1, "false_alarms": 1, "correct_safe": 2,
        "precision": 50, "recall": 50, "false_alarm_rate": 33.3}


def test_published_results():
    sources = client.get("/api/results").json()["sources"]
    assert len(sources) == 5
    for source in sources:
        for method in source["methods"].values():
            assert method["caught"] + method["missed"] == source["scams"]
            assert method["false_alarms"] + method["correct_safe"] == source["safe"]
